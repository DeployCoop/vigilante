import { execa } from 'execa';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { BaseModule } from '../base.js';
import { execStream } from '../../utils/exec.js';
import { applyK8sTlsSecret } from '../../engine/certs.js';
import { ensureNamespace, getClusterContextArgs, getKubeExecutionEnv } from '../../engine/k8s.js';
import { resolveChartValuesArgs } from '../../engine/helm.js';
import { getVigilanteConfigDir } from '../../engine/config.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// R44: pin the vendored chart version (Chart.yaml version: 0.1.0).
export const BLOODHOUND_CHART_VERSION = '0.1.0';

// The three BloodHound passwords are generated once at install, persisted
// 0600 under the vigilante config dir, and reused on reinstall so upgrades
// do not lock the operator out (the Postgres/Neo4j data is keyed to them).
// They are never printed or logged. All three are plain strings consumed
// as container env vars — there is no bcrypt/hash coupling like Wazuh's
// indexer/dashboard passwords — so random values work. base64url is
// URL-safe, which matters because two of them land inside connection
// strings (postgresql:// and neo4j://). The neo4j and admin passwords
// shipped as the SAME published default; they are now independent.
export const BLOODHOUND_POSTGRES_PASSWORD_FILE = 'bloodhound/postgres-password';
export const BLOODHOUND_NEO4J_PASSWORD_FILE = 'bloodhound/neo4j-password';
export const BLOODHOUND_ADMIN_PASSWORD_FILE = 'bloodhound/admin-password';

export function getBloodhoundPostgresPasswordFile() {
  return path.join(getVigilanteConfigDir(), BLOODHOUND_POSTGRES_PASSWORD_FILE);
}

export function getBloodhoundNeo4jPasswordFile() {
  return path.join(getVigilanteConfigDir(), BLOODHOUND_NEO4J_PASSWORD_FILE);
}

export function getBloodhoundAdminPasswordFile() {
  return path.join(getVigilanteConfigDir(), BLOODHOUND_ADMIN_PASSWORD_FILE);
}

async function resolveBloodhoundPassword(passwordFile) {
  try {
    const stat = await fs.lstat(passwordFile);
    if (stat.isSymbolicLink() || !stat.isFile()) {
      throw new Error(`Refusing to use BloodHound password file '${passwordFile}': not a regular file`);
    }
    const existing = (await fs.readFile(passwordFile, 'utf8')).trim();
    if (existing) {
      await fs.chmod(passwordFile, 0o600).catch(() => {});
      return existing;
    }
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }
  const password = crypto.randomBytes(24).toString('base64url');
  await fs.mkdir(path.dirname(passwordFile), { recursive: true, mode: 0o700 });
  await fs.writeFile(passwordFile, `${password}\n`, { mode: 0o600, flag: 'wx' });
  return password;
}

const DNS_LABEL_RE = /^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/;
function assertBloodhoundNamespace(ns) {
  if (!DNS_LABEL_RE.test(ns) || ns.length > 63) throw new Error(`Invalid namespace '${ns}': expected a DNS label`);
  return ns;
}
async function resolveBloodhoundKubeContext(clusterName, provider) {
  const ctxArgs = await getClusterContextArgs(clusterName, provider || null);
  const kubeContext = ctxArgs[ctxArgs.indexOf('--context') + 1];
  if (!kubeContext) throw new Error(`Could not resolve kube context for cluster '${clusterName}'; refusing ambient/hardcoded context`);
  return { ctxArgs, kubeContext };
}

export async function resolveBloodhoundPostgresPassword() {
  return resolveBloodhoundPassword(getBloodhoundPostgresPasswordFile());
}

export async function resolveBloodhoundNeo4jPassword() {
  return resolveBloodhoundPassword(getBloodhoundNeo4jPasswordFile());
}

export async function resolveBloodhoundAdminPassword() {
  return resolveBloodhoundPassword(getBloodhoundAdminPasswordFile());
}

export class BloodHoundModule extends BaseModule {
  constructor() {
    super({
      id: 'bloodhound',
      name: 'BloodHound CE Attack Path & Identity Graph',
      description: 'Active Directory and cloud security attack path analysis using Neo4j graph theory',
      category: 'recon',
      version: '0.1.0',
      dependencies: [],
      defaultEnabled: false
    });
    this.namespace = 'bloodhound';
    this.tlsSecretName = 'bloodhound-tls';
  }

  /**
   * Install BloodHound into target namespace.
   */
  async install({
    domain = 'vigilante.local',
    certPath = null,
    keyPath = null,
    clusterName = 'vigilante-dev',
    namespace = null,
    onLog = null,
    options = {}
  } = {}) {
    const targetNamespace = assertBloodhoundNamespace(namespace || options?.namespace || this.namespace);
    const targetTlsSecret = `${targetNamespace}-tls`;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'bloodhound';
    const releaseName = isStandardNs ? 'bloodhound' : `${targetNamespace}-bloodhound`;
    const ingressHost = isStandardNs ? `bloodhound.${domain}` : `${targetNamespace}-bloodhound.${domain}`;
    const provider = options?.provider || null;
    const { ctxArgs, kubeContext } = await resolveBloodhoundKubeContext(clusterName, provider);
    const kubeEnv = getKubeExecutionEnv();

    if (onLog) onLog(`[bloodhound] Preparing namespace '${targetNamespace}' on cluster '${clusterName}' (context '${kubeContext}')...`);
    await ensureNamespace(targetNamespace, { onLog, clusterName, provider, ctxArgs, requireContext: true });

    if (certPath && keyPath) {
      if (onLog) onLog(`[bloodhound] Injecting TLS secret '${targetTlsSecret}' into namespace '${targetNamespace}'...`);
      await applyK8sTlsSecret({
        namespace: targetNamespace,
        secretName: targetTlsSecret,
        certPath,
        keyPath,
        onLog,
        clusterName,
        provider,
        ctxArgs,
        requireContext: true
      });
    }

    if (onLog) onLog(`[bloodhound] Deploying BloodHound CE '${releaseName}' (Ingress: https://${ingressHost})...`);
    const chartPath = path.join(__dirname, 'charts', 'bloodhound');
    const defaultValues = path.join(__dirname, 'values', 'bloodhound.yaml');

    const valuesArgs = await resolveChartValuesArgs({
      moduleId: this.id,
      chartName: 'bloodhound',
      defaultValuesPath: defaultValues,
      customValuesPath: options?.customValuesPath || options?.values,
      customValuesDir: options?.customValuesDir || options?.valuesDir,
      domain,
      tlsSecretName: targetTlsSecret,
      namespace: targetNamespace,
      clusterName,
      onLog
    });
    try {
      // The three passwords travel via a generated override values file
      // (-f AFTER the module values, so it wins) — never --set, whose
      // values are visible in `ps` and land in the exec log. The override
      // is removed after install; the passwords themselves live in the
      // persisted 0600 files.
      const [postgresPassword, neo4jPassword, adminPassword] = await Promise.all([
        resolveBloodhoundPostgresPassword(),
        resolveBloodhoundNeo4jPassword(),
        resolveBloodhoundAdminPassword()
      ]);
      const passwordsOverrideDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-bloodhound-passwords-'));
      const passwordsOverridePath = path.join(passwordsOverrideDir, 'passwords.yaml');
      await fs.writeFile(passwordsOverridePath, [
        '# Generated by vigilante at install time. Holds the random BloodHound',
        '# passwords — do not commit, do not print. Removed after install.',
        'postgres:',
        `  password: ${JSON.stringify(postgresPassword)}`,
        'neo4j:',
        `  password: ${JSON.stringify(neo4jPassword)}`,
        'admin:',
        `  password: ${JSON.stringify(adminPassword)}`,
        ''
      ].join('\n'), { mode: 0o600 });

      const helmArgs = [
        'upgrade', '--install', '--wait', '--atomic', releaseName, chartPath,
        '--version', BLOODHOUND_CHART_VERSION,
        '--namespace', targetNamespace,
        '--kube-context', kubeContext,
        ...valuesArgs,
        '--values', passwordsOverridePath,
        '--set', `ingress.hosts[0].host=${ingressHost}`,
        '--set', `ingress.tls[0].secretName=${targetTlsSecret}`,
        '--set', `ingress.tls[0].hosts[0]=${ingressHost}`
      ];

      try {
        await execStream('helm', helmArgs, { onLog, env: kubeEnv });
      } finally {
        await fs.rm(passwordsOverrideDir, { recursive: true, force: true });
      }
    } finally {
      await valuesArgs.cleanup();
    }

    if (onLog) {
      onLog(`[bloodhound] Successfully deployed BloodHound in namespace '${targetNamespace}'! Ingress: https://${ingressHost}`);
      onLog(`[bloodhound] Passwords generated and stored 0600 at ${getBloodhoundPostgresPasswordFile()}, ${getBloodhoundNeo4jPasswordFile()}, ${getBloodhoundAdminPasswordFile()}; they are not printed. Log in as admin with the admin password.`);
    }
  }

  /**
   * Uninstall BloodHound.
   */
  async uninstall({ clusterName = 'vigilante-dev', namespace = null, onLog = null, deleteNamespace = false, provider: providerArg = null, options = {} } = {}) {
    const targetNamespace = assertBloodhoundNamespace(namespace || this.namespace);
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'bloodhound';
    const releaseName = isStandardNs ? 'bloodhound' : `${targetNamespace}-bloodhound`;
    const provider = providerArg || options?.provider || null;
    const { ctxArgs, kubeContext } = await resolveBloodhoundKubeContext(clusterName, provider);
    const kubeEnv = getKubeExecutionEnv();
    const errors = [];
    const steps = { helm: 'pending', namespace: 'skipped' };

    if (onLog) onLog(`[bloodhound] Uninstalling BloodHound from namespace '${targetNamespace}' (context '${kubeContext}')...`);
    try {
      await execa('helm', ['uninstall', releaseName, '-n', targetNamespace, '--kube-context', kubeContext], { env: kubeEnv });
      steps.helm = 'done';
    } catch (err) {
      const msg = `${err.stderr || ''} ${err.message || ''}`;
      if (/not found|no such release/i.test(msg)) steps.helm = 'absent';
      else { steps.helm = 'failed'; errors.push(`helm uninstall failed: ${err.message}`); }
    }

    if (deleteNamespace) {
      if (['default', 'kube-system', 'kube-public', 'kube-node-lease'].includes(targetNamespace)) {
        steps.namespace = 'refused';
        errors.push(`refusing to delete system namespace '${targetNamespace}'`);
      } else if (steps.helm === 'failed') {
        steps.namespace = 'skipped-helm-failed';
      } else {
        if (onLog) onLog(`[bloodhound] Deleting namespace '${targetNamespace}'...`);
        try {
          await execa('kubectl', [...ctxArgs, 'delete', 'namespace', targetNamespace, '--timeout=60s', '--ignore-not-found=true'], { env: kubeEnv });
          steps.namespace = 'done';
        } catch (err) {
          steps.namespace = 'failed';
          errors.push(`namespace delete failed: ${err.message}`);
        }
      }
    }
    const result = { ok: errors.length === 0, success: errors.length === 0, namespace: targetNamespace, releaseName, steps, errors };
    if (errors.length) {
      const err = new Error(`bloodhound uninstall incomplete: ${errors.join('; ')}`);
      err.result = result;
      throw err;
    }
    return result;
  }

  /**
   * Check status of BloodHound.
   */
  async status({ domain = 'vigilante.local', clusterName = 'vigilante-dev', namespace = null, provider = null, options = {} } = {}) {
    const targetNamespace = namespace || this.namespace;

    try {
      const { ctxArgs } = await resolveBloodhoundKubeContext(clusterName, provider || options?.provider || null);
      const { stdout: podsJson } = await execa('kubectl', [
        ...ctxArgs,
        'get', 'pods',
        '-n', targetNamespace,
        '--request-timeout=3s',
        '-o', 'json'
      ], { env: getKubeExecutionEnv() });
      const parsed = JSON.parse(podsJson);
      const pods = (parsed.items || []).map(p => ({
        name: p.metadata.name,
        namespace: p.metadata.namespace || targetNamespace,
        phase: p.status.phase,
        ready: Array.isArray(p.status.containerStatuses) && p.status.containerStatuses.length > 0 && p.status.containerStatuses.every(c => c.ready),
        restarts: p.status.containerStatuses?.reduce((acc, c) => acc + c.restartCount, 0) || 0
      }));

      const isInstalled = pods.length > 0;
      const allReady = isInstalled && pods.every(p => p.ready || p.phase === 'Succeeded');

      return {
        id: this.id,
        name: this.name,
        namespace: targetNamespace,
        installed: isInstalled,
        reachable: true,
        status: allReady ? 'Ready' : isInstalled ? 'Deploying / Degraded' : 'Not Installed',
        pods,
        endpoints: await this.getEndpoints({ domain, namespace: targetNamespace })
      };
    } catch (err) {
      return {
        id: this.id,
        name: this.name,
        namespace: targetNamespace,
        installed: false,
        reachable: false,
        status: 'Unknown (cluster unreachable or context unresolved)',
        error: err.message,
        pods: [],
        endpoints: []
      };
    }
  }

  /**
   * List endpoints for BloodHound.
   */
  async getEndpoints({ domain = 'vigilante.local', namespace = null } = {}) {
    const targetNamespace = namespace || this.namespace;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'bloodhound';
    const webUrl = isStandardNs ? `https://bloodhound.${domain}` : `https://${targetNamespace}-bloodhound.${domain}`;

    return [
      {
        name: `BloodHound CE Web Dashboard (${targetNamespace})`,
        url: webUrl,
        namespace: targetNamespace,
        description: 'BloodHound CE attack path and Active Directory relationship graph UI'
      }
    ];
  }
}
