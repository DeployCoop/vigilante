import { execa } from 'execa';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { getInstanceCertsDir, ensureVigilanteConfig } from './config.js';
import { ensureInstanceDirs } from './instances.js';
import { ensureNamespace, safeKubectlApply, resolveKubeContextOptions, getKubeExecutionEnv } from './k8s.js';
import { logger } from '../utils/logger.js';

/**
 * Resolve target certificate directory from options or instance name
 * @param {string|Object} [options]
 * @returns {string}
 */
function resolveCertDir(options) {
  if (typeof options === 'string' && options.trim()) {
    return options.trim();
  }
  if (options && typeof options === 'object') {
    if (options.certDir) return options.certDir;
    const instance = options.instanceName || options.clusterName || 'vigilante-dev';
    return getInstanceCertsDir(instance);
  }
  return getInstanceCertsDir('vigilante-dev');
}

/**
 * A domain becomes both a filename (`<domain>.pem`) and a positional mkcert
 * argument, so it must be a plain dotted hostname: no path separators, no
 * '..', no leading '-' (which mkcert would parse as a flag).
 */
const DOMAIN_PATTERN = /^(?=.{1,253}$)[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)*$/;

export function isValidDomain(domain) {
  return typeof domain === 'string' && DOMAIN_PATTERN.test(domain);
}

function assertValidDomain(domain) {
  if (!isValidDomain(domain)) {
    throw new Error(`Invalid domain '${domain}': expected a dotted hostname (letters, digits, hyphens, dots)`);
  }
}

const DNS_LABEL_PATTERN = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/;

function assertDnsLabel(value, label) {
  if (typeof value !== 'string' || value.length > 63 || !DNS_LABEL_PATTERN.test(value)) {
    throw new Error(`Invalid ${label} '${value}': expected a DNS-1123 label`);
  }
}

/**
 * Validate a cert/key pair on disk (V44): both must be non-empty regular
 * files (not symlinks), the certificate must parse, be within its
 * validity window, cover the expected names when given, and match the
 * private key. Existence alone reused expired/mismatched/empty files
 * forever. Returns { valid, reason?, expiresAt?, subjectAltName? }.
 */
async function validateCertKeyPair(certPath, keyPath, expectedNames = []) {
  let certPem;
  let keyPem;
  try {
    for (const filePath of [certPath, keyPath]) {
      const stat = await fs.lstat(filePath);
      if (stat.isSymbolicLink() || !stat.isFile() || stat.size === 0) {
        return { valid: false, reason: `${filePath} is not a non-empty regular file` };
      }
    }
    certPem = await fs.readFile(certPath, 'utf8');
    keyPem = await fs.readFile(keyPath, 'utf8');
  } catch (err) {
    return { valid: false, reason: `Unreadable cert/key: ${err.message}` };
  }

  let cert;
  try {
    cert = new crypto.X509Certificate(certPem);
  } catch {
    return { valid: false, reason: 'Certificate does not parse as X.509' };
  }

  const now = Date.now();
  const validFrom = Date.parse(cert.validFrom);
  const validTo = Date.parse(cert.validTo);
  if (!Number.isFinite(validFrom) || !Number.isFinite(validTo) || now < validFrom || now > validTo) {
    return { valid: false, reason: `Certificate is expired or not yet valid (valid ${cert.validFrom} to ${cert.validTo})`, expiresAt: cert.validTo };
  }

  if (expectedNames.length > 0) {
    const san = cert.subjectAltName || '';
    const dnsNames = san.split(',').map((s) => s.trim()).filter((s) => s.startsWith('DNS:')).map((s) => s.slice(4).toLowerCase());
    const covered = expectedNames.some((name) => dnsNames.includes(name.toLowerCase()));
    if (!covered) {
      return { valid: false, reason: `Certificate does not cover ${expectedNames.join(' or ')} (SAN: ${san || 'none'})`, expiresAt: cert.validTo };
    }
  }

  let key;
  try {
    key = crypto.createPrivateKey(keyPem);
  } catch {
    return { valid: false, reason: 'Private key does not parse' };
  }
  if (!cert.checkPrivateKey(key)) {
    return { valid: false, reason: 'Private key does not match certificate', expiresAt: cert.validTo };
  }

  return { valid: true, expiresAt: cert.validTo, subjectAltName: cert.subjectAltName || '' };
}

/**
 * Setup local certificates with mkcert in the instance certificates directory
 * @param {string} [domain='vigilante.local'] - Base domain
 * @param {string|Object} [options] - Custom directory or { certDir, instanceName, clusterName }
 */
export async function setupCertificates(domain = 'vigilante.local', options = null) {
  assertValidDomain(domain);
  await ensureVigilanteConfig();
  const certDir = resolveCertDir(options);
  await fs.mkdir(certDir, { recursive: true });

  const certPath = path.join(certDir, `${domain}.pem`);
  const keyPath = path.join(certDir, `${domain}-key.pem`);

  // Reuse existing certificates: every caller (up/apply/reset) used to
  // re-run mkcert -install and overwrite both PEM files on every run,
  // rotating the instance's TLS keys each time. Pass { force: true } to
  // regenerate deliberately.
  const force = Boolean(options && typeof options === 'object' && options.force);
  if (!force) {
    const existing = await checkCertificates(domain, options);
    if (existing.exists) {
      logger.info('CERTS:SETUP', `Certificates for *.${domain} already present and valid in ${certDir}; reusing (pass { force: true } to regenerate).`);
      return {
        certPath: existing.certPath,
        keyPath: existing.keyPath,
        certDir,
        domain,
        caRoot: '',
        regenerated: false
      };
    }
  }

  logger.info('CERTS:SETUP', `Generating certificates for *.${domain} in ${certDir}`);

  // 1. Ensure mkcert local CA is installed
  await execa('mkcert', ['-install']);

  // 2. Fetch CA root path
  let caRoot = '';
  try {
    const { stdout } = await execa('mkcert', ['-CAROOT']);
    caRoot = stdout.trim();
  } catch {
    // Non-fatal if CAROOT output fails
  }

  // 3. Generate wildcard certs for base domain and subdomains
  await execa('mkcert', [
    '-cert-file', certPath,
    '-key-file', keyPath,
    domain,
    `*.${domain}`,
    'localhost',
    '127.0.0.1'
  ]);

  await fs.chmod(keyPath, 0o600).catch(() => {});
  return {
    certPath,
    keyPath,
    certDir,
    domain,
    caRoot,
    regenerated: true
  };
}

/**
 * Check certificates on disk. `exists` means present AND valid (V44):
 * parseable, unexpired, covering the domain (or its wildcard), and
 * matching the private key — an expired/mismatched/empty/symlinked pair
 * reports exists:false with `present` and `reason` so setup regenerates
 * instead of reusing it forever.
 * @param {string} [domain='vigilante.local']
 * @param {string|Object} [options]
 */
export async function checkCertificates(domain = 'vigilante.local', options = null) {
  const certDir = resolveCertDir(options);
  if (!isValidDomain(domain)) {
    // Never build a filesystem path from an invalid domain.
    return { exists: false, present: false, valid: false, certPath: null, keyPath: null, certDir, error: `Invalid domain '${domain}'` };
  }
  const certPath = path.join(certDir, `${domain}.pem`);
  const keyPath = path.join(certDir, `${domain}-key.pem`);

  let present = false;
  try {
    await fs.access(certPath);
    await fs.access(keyPath);
    present = true;
  } catch {
    return { exists: false, present: false, valid: false, certPath, keyPath, certDir };
  }

  const result = await validateCertKeyPair(certPath, keyPath, [domain, `*.${domain}`]);
  return {
    exists: result.valid,
    present,
    valid: result.valid,
    reason: result.reason || null,
    expiresAt: result.expiresAt || null,
    certPath,
    keyPath,
    certDir
  };
}

/**
 * Inject TLS certificate as Kubernetes Secret
 */
export async function applyK8sTlsSecret({
  namespace = 'default',
  secretName = 'vigilante-tls',
  certPath,
  keyPath,
  onLog = null,
  // V02/V17: named-cluster context must be threaded through; without it
  // the TLS secret would land on the ambient cluster.
  clusterName = null,
  provider = null,
  context = null,
  ctxArgs = null,
  contextArgs = null,
  // AB-17: requireContext is the default — a TLS private-key Secret
  // must never land on the ambient cluster. allowAmbient:true is the
  // explicit legacy opt-out.
  requireContext = true,
  allowAmbient = false,
  kubeEnv = null
}) {
  const resolved = await resolveKubeContextOptions(
    { clusterName, provider, context, ctxArgs: ctxArgs || contextArgs, requireContext, allowAmbient, kubeEnv: kubeEnv || getKubeExecutionEnv() },
    'applyK8sTlsSecret'
  );
  const resolvedCtxArgs = resolved.ctxArgs;
  // secretName/namespace are positional kubectl args (flag injection if
  // they start with '-'), and cert/key paths are read into a cluster
  // Secret: validate all of them before touching the cluster (V44).
  assertDnsLabel(namespace, 'namespace');
  assertDnsLabel(secretName, 'secretName');
  if (!certPath || !keyPath) {
    throw new Error('applyK8sTlsSecret requires certPath and keyPath');
  }
  const pair = await validateCertKeyPair(certPath, keyPath);
  if (!pair.valid) {
    throw new Error(`Refusing to apply TLS secret '${secretName}': ${pair.reason}`);
  }

  // 1. Ensure namespace exists safely
  await ensureNamespace(namespace, {
    onLog, clusterName, provider,
    ctxArgs: resolvedCtxArgs, kubeEnv: resolved.kubeEnv,
    allowAmbient: resolvedCtxArgs.length === 0
  });

  // 2. Create or update secret
  const { stdout: secretYaml } = await execa('kubectl', [
    'create', 'secret', 'tls', secretName,
    `--cert=${certPath}`,
    `--key=${keyPath}`,
    '-n', namespace,
    '--dry-run=client', '-o', 'yaml'
  ], { env: resolved.kubeEnv });

  await safeKubectlApply(secretYaml, {
    onLog, clusterName, provider,
    ctxArgs: resolvedCtxArgs, kubeEnv: resolved.kubeEnv,
    allowAmbient: resolvedCtxArgs.length === 0
  });

  return {
    namespace,
    secretName
  };
}
