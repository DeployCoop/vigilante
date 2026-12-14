import { execa } from 'execa';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { BaseModule } from '../base.js';
import { execStream } from '../../utils/exec.js';
import { applyK8sTlsSecret } from '../../engine/certs.js';
import { ensureNamespace, getClusterContextArgs, getKubeExecutionEnv } from '../../engine/k8s.js';
import { resolveChartValuesArgs } from '../../engine/helm.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export const ARTEX_CHART_VERSION = '0.1.0';
// TODO(V04): pin by digest once a verifiable upstream digest/tag is confirmed
// (chart appVersion claims 0.7.1 but the published tag was not verifiable in
// the 2026-12-14 audit). Do not invent a digest. Until then installs pull
// :latest -- see docs/ARTEX.md.
export const ARTEX_IMAGE = 'ghcr.io/baarai/artex:latest';
export const ARTEX_IMAGE_PINNED = false;

const SYSTEM_NAMESPACES = new Set(['kube-system', 'kube-public', 'kube-node-lease']);
const HOSTNAME_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/i;
const DNS_LABEL_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;

export function assertValidArtexDomain(domain) {
  // Rejecting commas/quotes/newlines here is what stops Helm --set and
  // quoted-YAML injection via the domain (V09).
  if (typeof domain !== 'string' || !HOSTNAME_RE.test(domain)) {
    throw new Error(`Invalid ARTEX domain '${domain}': expected a plain hostname`);
  }
  return domain.toLowerCase();
}

export function assertValidArtexNamespace(namespace, { forInstall = false } = {}) {
  if (typeof namespace !== 'string' || namespace.length > 63 || !DNS_LABEL_RE.test(namespace)) {
    throw new Error(`Invalid ARTEX namespace '${namespace}': expected a DNS label`);
  }
  if (forInstall && SYSTEM_NAMESPACES.has(namespace)) {
    throw new Error(`Refusing to install ARTEX into system namespace '${namespace}'`);
  }
  const releaseName = namespace === 'default' || namespace === 'artex' ? 'artex' : `${namespace}-artex`;
  if (releaseName.length > 53) throw new Error(`ARTEX release name '${releaseName}' exceeds Helm's 53-char limit`);
  return namespace;
}

function assertValidTimeout(timeout) {
  const value = timeout || '10m';
  if (!/^\d{1,4}(s|m|h)$/.test(value)) throw new Error(`Invalid ARTEX install timeout '${value}'`);
  return value;
}

/**
 * Resolve the kube context for the named cluster and FAIL CLOSED (V02):
 * an empty/ambient context must never decide where a pentest platform is
 * installed or deleted. Returns { ctxArgs, kubeContext }.
 */
async function resolveArtexKubeContext(clusterName, provider) {
  const ctxArgs = await getClusterContextArgs(clusterName, provider);
  const idx = Array.isArray(ctxArgs) ? ctxArgs.indexOf('--context') : -1;
  const kubeContext = idx !== -1 ? ctxArgs[idx + 1] : null;
  if (!kubeContext) {
    throw new Error(
      `Refusing ARTEX operation: no kube context resolved for cluster '${clusterName}' ` +
      '(ambient-context fallback is disabled for ARTEX install/uninstall/status)'
    );
  }
  return { ctxArgs, kubeContext };
}

function isNotFoundError(err) {
  return /NotFound|not found|does not exist|release: not found/i.test(`${err?.stderr || ''} ${err?.message || ''}`);
}
const SECRET_SUFFIX = 'credentials';

/**
 * Resolve ARTEX credentials (POSTGRES_PASSWORD and ARTEX_RUNNER_TOKEN).
 * Reuses existing complete Secret on reinstall, fails closed on incomplete
 * Secret, and generates fresh random values when missing without printing them.
 */
async function resolveArtexCredentials({ namespace, releaseName, clusterName, provider, ctxArgs, options = {}, onLog = null }) {
  const provided = {
    postgresPassword: options.postgresPassword || null,
    runnerToken: options.runnerToken || null
  };
  // NOTE(V16): provided credentials no longer bypass the existing-Secret
  // check -- silently changing the Postgres password against an existing
  // PVC desyncs auth (Postgres reads it only on first init).
  const secretName = `${releaseName}-${SECRET_SUFFIX}`;
  const kubeEnv = getKubeExecutionEnv();

  try {
    const { stdout } = await execa(
      'kubectl',
      ['get', 'secret', secretName, '-n', namespace, '-o', 'json', ...ctxArgs],
      { env: kubeEnv }
    );
    const data = JSON.parse(stdout).data || {};
    const fromSecret = (key) => (data[key] ? Buffer.from(data[key], 'base64').toString('utf8') : null);
    const reused = {
      postgresPassword: provided.postgresPassword || fromSecret('POSTGRES_PASSWORD'),
      runnerToken: provided.runnerToken || fromSecret('ARTEX_RUNNER_TOKEN')
    };
    if (reused.postgresPassword && reused.runnerToken) {
      const differs =
        (provided.postgresPassword && provided.postgresPassword !== fromSecret('POSTGRES_PASSWORD')) ||
        (provided.runnerToken && provided.runnerToken !== fromSecret('ARTEX_RUNNER_TOKEN'));
      if (differs && options.allowCredentialRotation !== true) {
        throw new Error(
          'Provided ARTEX credentials differ from the existing Secret; refusing silent rotation ' +
          '(Postgres PVC password would desync). Pass options.allowCredentialRotation=true only ' +
          'after rotating the database password / wiping the PVC -- see docs/ARTEX.md.'
        );
      }
      if (differs && onLog) onLog('[artex] WARNING: credential rotation explicitly allowed; ensure the Postgres PVC password was rotated too.');
      if (onLog) onLog(`[artex] Reusing existing credentials from Secret '${secretName}' in namespace '${namespace}'.`);
      return { ...reused, generated: false };
    }
    throw new Error(
      `ARTEX Secret '${secretName}' in namespace '${namespace}' exists but is missing credentials; ` +
      'delete it or pass postgresPassword and runnerToken via options to regenerate'
    );
  } catch (err) {
    const msg = `${err?.stderr || ''} ${err?.message || ''}`;
    if (/NotFound|not found|does not exist/i.test(msg)) {
      const generated = {
        postgresPassword: provided.postgresPassword || crypto.randomBytes(24).toString('base64url'),
        runnerToken: provided.runnerToken || crypto.randomBytes(24).toString('base64url')
      };
      if (onLog) {
        onLog(`[artex] Generated fresh credentials in Secret '${secretName}' (values are never printed).`);
      }
      return { ...generated, generated: true };
    }
    throw err;
  }
}

export class ArtexModule extends BaseModule {
  constructor() {
    super({
      id: 'artex',
      name: 'ARTEX Autonomous Pentest Platform',
      description: 'Self-hosted LLM-driven autonomous penetration testing platform (BaaRai/ARTEX) with planner/worker agents, asset & exploration graphs, and MITM traffic capture',
      category: 'recon',
      version: '0.1.0',
      dependencies: [],
      defaultEnabled: false
    });
    this.namespace = 'artex';
    this.tlsSecretName = 'artex-tls';
  }

  /**
   * Return static runtime metadata for ARTEX.
   */
  getRuntimeInfo() {
    return {
      image: ARTEX_IMAGE,
      consolePort: 8787,
      proxyPort: 8788,
      upstream: 'https://github.com/BaaRai/ARTEX',
      license: 'AGPL-3.0',
      imagePinned: ARTEX_IMAGE_PINNED
    };
  }

  /**
   * Install ARTEX into target namespace.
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
    domain = assertValidArtexDomain(domain);
    const targetNamespace = assertValidArtexNamespace(namespace || options?.namespace || this.namespace, { forInstall: true });
    const targetTlsSecret = `${targetNamespace}-tls`;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'artex';
    const releaseName = isStandardNs ? 'artex' : `${targetNamespace}-artex`;
    const ingressHost = isStandardNs ? `artex.${domain}` : `${targetNamespace}-artex.${domain}`;
    const provider = options?.provider || null;
    const kubeEnv = getKubeExecutionEnv();
    const timeout = assertValidTimeout(options?.timeout);
    // Fail closed before touching anything if the target cluster context
    // cannot be resolved (V02). ctxArgs is threaded into the shared k8s
    // helpers so namespace/TLS-secret writes hit the same cluster.
    const { ctxArgs, kubeContext } = await resolveArtexKubeContext(clusterName, provider);

    if (onLog) onLog(`[artex] Preparing namespace '${targetNamespace}' on cluster '${clusterName}' (context '${kubeContext}')...`);
    await ensureNamespace(targetNamespace, { clusterName, provider, onLog, ctxArgs, requireContext: true });

    if (certPath && keyPath) {
      if (onLog) onLog(`[artex] Injecting mkcert TLS secret '${targetTlsSecret}' into namespace '${targetNamespace}'...`);
      await applyK8sTlsSecret({
        namespace: targetNamespace,
        secretName: targetTlsSecret,
        certPath,
        keyPath,
        clusterName,
        provider,
        ctxArgs,
        requireContext: true
      });
    }

    if (options?.sourceDir) {
      // Latent arbitrary-directory docker build (V09): explicit operator opt-in only.
      if (options.allowLocalSourceBuild !== true) {
        throw new Error('ARTEX options.sourceDir requires options.allowLocalSourceBuild=true (operator-only)');
      }
      const dockerfile = path.join(options.sourceDir, 'Dockerfile');
      if (!fsSync.existsSync(dockerfile)) {
        throw new Error(`ARTEX sourceDir '${options.sourceDir}' has no Dockerfile`);
      }
      if (onLog) onLog(`[artex] Building local image '${ARTEX_IMAGE}' from ${options.sourceDir}...`);
      await execStream('docker', ['build', '-t', ARTEX_IMAGE, options.sourceDir], { onLog });
    }

    if (provider !== 'k3s') {
      let imgExists = '';
      try {
        ({ stdout: imgExists } = await execa('docker', ['images', '-q', ARTEX_IMAGE]));
      } catch (err) {
        if (options?.sourceDir) throw new Error(`Local ARTEX image was built but docker is unavailable to import it: ${err.message}`);
        if (onLog) onLog('[artex] docker unavailable; skipping local image import, cluster will pull the image.');
      }
      if (imgExists && imgExists.trim()) {
        if (onLog) onLog(`[artex] Importing local image '${ARTEX_IMAGE}' into k3d cluster '${clusterName}'...`);
        // Import failure must not silently fall back to pulling :latest (V09).
        await execa('k3d', ['image', 'import', ARTEX_IMAGE, '-c', clusterName]);
      } else if (options?.sourceDir) {
        throw new Error('Local ARTEX image build did not produce an image to import; refusing to pull :latest instead');
      }
    }

    const creds = await resolveArtexCredentials({
      namespace: targetNamespace,
      releaseName,
      clusterName,
      provider,
      ctxArgs,
      options,
      onLog
    });

    const overrideDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-artex-secrets-'));
    const overridePath = path.join(overrideDir, 'secrets.yaml');
    await fs.writeFile(
      overridePath,
      [
        '# Generated by vigilante at install time — removed after install.',
        'secrets:',
        `  postgresPassword: ${JSON.stringify(creds.postgresPassword)}`,
        `  runnerToken: ${JSON.stringify(creds.runnerToken)}`,
        ''
      ].join('\n'),
      { mode: 0o600 }
    );

    try {
      if (onLog) onLog(`[artex] Deploying ARTEX '${releaseName}' (Console: https://${ingressHost})...`);
      const chartPath = path.join(__dirname, 'charts', 'artex');
      const defaultValues = path.join(__dirname, 'values', 'artex.yaml');

      const valuesArgs = await resolveChartValuesArgs({
        moduleId: this.id,
        chartName: 'artex',
        defaultValuesPath: defaultValues,
        customValuesPath: options?.customValuesPath || options?.values,
        customValuesDir: options?.customValuesDir || options?.valuesDir,
        domain,
        tlsSecretName: targetTlsSecret,
        namespace: targetNamespace,
        clusterName,
        onLog
      });

      const helmArgs = [
        'upgrade', '--install', releaseName, chartPath,
        '--version', ARTEX_CHART_VERSION,
        '--namespace', targetNamespace,
        '--kube-context', kubeContext,
        '--wait', '--atomic',
        '--timeout', timeout,
        ...valuesArgs,
        '--values', overridePath,
        '--set', `ingress.hosts[0].host=${ingressHost}`,
        '--set', `ingress.tls[0].secretName=${targetTlsSecret}`,
        '--set', `ingress.tls[0].hosts[0]=${ingressHost}`
      ];

      await execStream('helm', helmArgs, { onLog, env: kubeEnv });

      if (onLog) {
        onLog(`[artex] Successfully deployed ARTEX in namespace '${targetNamespace}' (helm --wait passed)!`);
        onLog(`[artex] Web Console (8787): https://${ingressHost} | MITM Proxy (8788): ${releaseName}-proxy.${targetNamespace}.svc.cluster.local:8788`);
      }
    } finally {
      await fs.rm(overrideDir, { recursive: true, force: true });
    }
  }

  /**
   * Uninstall ARTEX and clean up PVCs (V02/V03). Context is resolved first
   * and fails closed; every step's result is propagated, PVC/namespace
   * deletion only follows confirmed release removal, and absence is
   * verified before success is reported. Throws (with .result) on failure.
   */
  async uninstall({
    clusterName = 'vigilante-dev',
    namespace = null,
    onLog = null,
    deleteNamespace = false,
    provider = null
  } = {}) {
    const targetNamespace = assertValidArtexNamespace(namespace || this.namespace);
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'artex';
    const releaseName = isStandardNs ? 'artex' : `${targetNamespace}-artex`;
    const kubeEnv = getKubeExecutionEnv();
    const { ctxArgs, kubeContext } = await resolveArtexKubeContext(clusterName, provider);
    const steps = { helm: 'pending', pvcs: 'pending', namespace: 'skipped', verified: false };
    const errors = [];

    if (onLog) onLog(`[artex] Uninstalling ARTEX from namespace '${targetNamespace}' (context '${kubeContext}')...`);
    try {
      await execa('helm', ['uninstall', releaseName, '-n', targetNamespace, '--kube-context', kubeContext, '--wait', '--timeout', '5m'], { env: kubeEnv });
      steps.helm = 'removed';
    } catch (err) {
      if (isNotFoundError(err)) steps.helm = 'not-found';
      else { steps.helm = 'failed'; errors.push(`helm uninstall: ${err.message}`); }
    }

    if (steps.helm === 'removed' || steps.helm === 'not-found') {
      try {
        await execa('kubectl', ['delete', 'pvc', '-n', targetNamespace, '-l', 'app.kubernetes.io/name=artex', '--ignore-not-found=true', ...ctxArgs], { env: kubeEnv });
        steps.pvcs = 'removed';
      } catch (err) {
        steps.pvcs = 'failed'; errors.push(`PVC delete: ${err.message}`);
      }
    } else {
      steps.pvcs = 'skipped-release-removal-failed';
    }

    if (deleteNamespace) {
      if (targetNamespace === 'default' || SYSTEM_NAMESPACES.has(targetNamespace)) {
        steps.namespace = 'refused-system-namespace';
        errors.push(`Refusing to delete namespace '${targetNamespace}'`);
      } else if (errors.length > 0) {
        steps.namespace = 'skipped-earlier-failure';
      } else {
        try {
          await execa('kubectl', ['delete', 'namespace', targetNamespace, '--timeout=60s', '--ignore-not-found=true', ...ctxArgs], { env: kubeEnv });
          steps.namespace = 'removed';
        } catch (err) {
          steps.namespace = 'failed'; errors.push(`namespace delete: ${err.message}`);
        }
      }
    }

    // Verify absence before reporting uninstalled (skipped if ns deleted).
    if (errors.length === 0 && steps.namespace !== 'removed') {
      try {
        const { stdout } = await execa('kubectl', ['get', 'pods,pvc', '-n', targetNamespace, '-l', 'app.kubernetes.io/name=artex', '-o', 'name', ...ctxArgs], { env: kubeEnv });
        const remaining = stdout.trim().split('\n').filter(Boolean);
        if (remaining.length > 0) errors.push(`ARTEX resources still present after uninstall: ${remaining.join(', ')}`);
        else steps.verified = true;
      } catch (err) {
        if (isNotFoundError(err)) steps.verified = true;
        else errors.push(`uninstall verification: ${err.message}`);
      }
    } else if (steps.namespace === 'removed') {
      steps.verified = true;
    }

    const result = { success: errors.length === 0, uninstalled: errors.length === 0, namespace: targetNamespace, releaseName, steps, errors };
    if (!result.success) {
      const err = new Error(`ARTEX uninstall incomplete: ${errors.join('; ')}`);
      err.result = result;
      throw err;
    }
    return result;
  }

  /**
   * Check deployment status of ARTEX.
   */
  async status({ domain = 'vigilante.local', clusterName = 'vigilante-dev', namespace = null, provider = null } = {}) {
    const targetNamespace = namespace || this.namespace;
    const kubeEnv = getKubeExecutionEnv();

    try {
      const { ctxArgs } = await resolveArtexKubeContext(clusterName, provider);
      const { stdout: podsJson } = await execa(
        'kubectl',
        [
          'get', 'pods',
          '-n', targetNamespace,
          '-l', 'app.kubernetes.io/name=artex',
          '--request-timeout=3s',
          '-o', 'json',
          ...ctxArgs
        ],
        { env: kubeEnv }
      );

      const parsed = JSON.parse(podsJson);
      const pods = (parsed.items || []).map((p) => ({
        name: p.metadata.name,
        namespace: p.metadata.namespace || targetNamespace,
        phase: p.status.phase,
        ready: Array.isArray(p.status.containerStatuses) && p.status.containerStatuses.length > 0 && p.status.containerStatuses.every((c) => c.ready),
        containers: (p.status.containerStatuses || []).map((c) => ({
          name: c.name,
          ready: c.ready,
          restarts: c.restartCount
        })),
        restarts: p.status.containerStatuses?.reduce((acc, c) => acc + c.restartCount, 0) || 0
      }));

      const isInstalled = pods.length > 0;
      const allReady = isInstalled && pods.every((p) => p.ready);

      return {
        id: this.id,
        name: this.name,
        namespace: targetNamespace,
        installed: isInstalled,
        reachable: true,
        status: allReady ? 'Ready' : isInstalled ? 'Deploying / Degraded' : 'Not Installed',
        pods,
        runtime: this.getRuntimeInfo(),
        endpoints: await this.getEndpoints({ domain, namespace: targetNamespace })
      };
    } catch (err) {
      // Unreachable/unresolved cluster is NOT "Not Installed" (V10).
      return {
        id: this.id,
        name: this.name,
        namespace: targetNamespace,
        installed: false,
        reachable: false,
        status: 'Unknown (cluster unreachable or context unresolved)',
        error: err.message,
        pods: [],
        runtime: this.getRuntimeInfo(),
        endpoints: []
      };
    }
  }

  /**
   * List accessible console and MITM proxy endpoints for ARTEX.
   */
  async getEndpoints({ domain = 'vigilante.local', namespace = null } = {}) {
    const targetNamespace = namespace || this.namespace;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'artex';
    const host = isStandardNs ? `artex.${domain}` : `${targetNamespace}-artex.${domain}`;

    return [
      {
        name: `ARTEX Web Console (${targetNamespace})`,
        url: `https://${host}`,
        namespace: targetNamespace,
        description: 'ARTEX autonomous pentesting console UI & REST API (port 8787)'
      },
      {
        name: `ARTEX MITM Recording Proxy (${targetNamespace})`,
        // Cluster-internal only: dedicated ClusterIP proxy Service (V04/V14);
        // ingress routes the console, not the proxy.
        url: `${isStandardNs ? 'artex' : `${targetNamespace}-artex`}-proxy.${targetNamespace}.svc.cluster.local:8788`,
        namespace: targetNamespace,
        description: 'ARTEX traffic-capturing MITM proxy (port 8788, cluster-internal only, not exposed via ingress)'
      }
    ];
  }
}
