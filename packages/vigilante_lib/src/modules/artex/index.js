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
export const ARTEX_IMAGE = 'ghcr.io/baarai/artex:latest';
const SECRET_SUFFIX = 'credentials';

/**
 * Resolve ARTEX credentials (POSTGRES_PASSWORD and ARTEX_RUNNER_TOKEN).
 * Reuses existing complete Secret on reinstall, fails closed on incomplete
 * Secret, and generates fresh random values when missing without printing them.
 */
async function resolveArtexCredentials({ namespace, releaseName, clusterName, provider, options = {}, onLog = null }) {
  const provided = {
    postgresPassword: options.postgresPassword || null,
    runnerToken: options.runnerToken || null
  };
  if (provided.postgresPassword && provided.runnerToken) {
    return { ...provided, generated: false };
  }

  const secretName = `${releaseName}-${SECRET_SUFFIX}`;
  const kubeEnv = getKubeExecutionEnv();

  try {
    const ctxArgs = await getClusterContextArgs(clusterName, provider);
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
      license: 'AGPL-3.0'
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
    const targetNamespace = namespace || options?.namespace || this.namespace;
    const targetTlsSecret = `${targetNamespace}-tls`;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'artex';
    const releaseName = isStandardNs ? 'artex' : `${targetNamespace}-artex`;
    const ingressHost = isStandardNs ? `artex.${domain}` : `${targetNamespace}-artex.${domain}`;
    const provider = options?.provider || null;
    const kubeEnv = getKubeExecutionEnv();

    if (onLog) onLog(`[artex] Preparing namespace '${targetNamespace}' on cluster '${clusterName}'...`);
    await ensureNamespace(targetNamespace, { clusterName, provider, onLog });

    if (certPath && keyPath) {
      if (onLog) onLog(`[artex] Injecting mkcert TLS secret '${targetTlsSecret}' into namespace '${targetNamespace}'...`);
      await applyK8sTlsSecret({
        namespace: targetNamespace,
        secretName: targetTlsSecret,
        certPath,
        keyPath,
        clusterName,
        provider
      });
    }

    if (options?.sourceDir) {
      const dockerfile = path.join(options.sourceDir, 'Dockerfile');
      if (fsSync.existsSync(dockerfile)) {
        if (onLog) onLog(`[artex] Building local image '${ARTEX_IMAGE}' from ${options.sourceDir}...`);
        await execStream('docker', ['build', '-t', ARTEX_IMAGE, options.sourceDir], { onLog });
      }
    }

    if (provider !== 'k3s') {
      try {
        const { stdout: imgExists } = await execa('docker', ['images', '-q', ARTEX_IMAGE]);
        if (imgExists && imgExists.trim()) {
          if (onLog) onLog(`[artex] Importing local image '${ARTEX_IMAGE}' into k3d cluster '${clusterName}'...`);
          await execa('k3d', ['image', 'import', ARTEX_IMAGE, '-c', clusterName]);
        }
      } catch {
        // Ignore if docker or k3d is not available in environment
      }
    }

    const creds = await resolveArtexCredentials({
      namespace: targetNamespace,
      releaseName,
      clusterName,
      provider,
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
        '--timeout', options?.timeout || '10m',
        ...valuesArgs,
        '--values', overridePath,
        '--set', `ingress.hosts[0].host=${ingressHost}`,
        '--set', `ingress.tls[0].secretName=${targetTlsSecret}`,
        '--set', `ingress.tls[0].hosts[0]=${ingressHost}`
      ];

      await execStream('helm', helmArgs, { onLog, env: kubeEnv });

      if (onLog) {
        onLog(`[artex] Successfully deployed ARTEX in namespace '${targetNamespace}'!`);
        onLog(`[artex] Web Console (8787): https://${ingressHost} | MITM Proxy (8788): artex.${targetNamespace}.svc.cluster.local:8788`);
      }
    } finally {
      await fs.rm(overrideDir, { recursive: true, force: true });
    }
  }

  /**
   * Uninstall ARTEX and clean up PVCs.
   */
  async uninstall({
    clusterName = 'vigilante-dev',
    namespace = null,
    onLog = null,
    deleteNamespace = false,
    provider = null
  } = {}) {
    const targetNamespace = namespace || this.namespace;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'artex';
    const releaseName = isStandardNs ? 'artex' : `${targetNamespace}-artex`;
    const kubeEnv = getKubeExecutionEnv();
    let ctxArgs = [];

    if (onLog) onLog(`[artex] Uninstalling ARTEX from namespace '${targetNamespace}'...`);
    try {
      await execa('helm', ['uninstall', releaseName, '-n', targetNamespace], { env: kubeEnv });
    } catch {
      // Ignore if already uninstalled
    }

    try {
      ctxArgs = await getClusterContextArgs(clusterName, provider);
      await execa(
        'kubectl',
        [
          'delete', 'pvc',
          '-n', targetNamespace,
          '-l', 'app.kubernetes.io/name=artex',
          '--ignore-not-found=true',
          ...ctxArgs
        ],
        { env: kubeEnv }
      );
    } catch {
      // Ignore if cluster unreachable
    }

    if (deleteNamespace && targetNamespace !== 'default' && targetNamespace !== 'kube-system') {
      if (onLog) onLog(`[artex] Deleting namespace '${targetNamespace}'...`);
      try {
        await execa(
          'kubectl',
          ['delete', 'namespace', targetNamespace, '--timeout=60s', ...ctxArgs],
          { env: kubeEnv }
        );
      } catch {
        // Ignore if already deleted
      }
    }
  }

  /**
   * Check deployment status of ARTEX.
   */
  async status({ domain = 'vigilante.local', clusterName = 'vigilante-dev', namespace = null, provider = null } = {}) {
    const targetNamespace = namespace || this.namespace;
    const kubeEnv = getKubeExecutionEnv();

    try {
      const ctxArgs = await getClusterContextArgs(clusterName, provider);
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
        ready: p.status.containerStatuses?.every((c) => c.ready) || false,
        containers: (p.status.containerStatuses || []).map((c) => ({
          name: c.name,
          ready: c.ready,
          restarts: c.restartCount
        })),
        restarts: p.status.containerStatuses?.reduce((acc, c) => acc + c.restartCount, 0) || 0
      }));

      const isInstalled = pods.length > 0;
      const allReady = isInstalled && pods.every((p) => p.ready || p.phase === 'Succeeded');

      return {
        id: this.id,
        name: this.name,
        namespace: targetNamespace,
        installed: isInstalled,
        status: allReady ? 'Ready' : isInstalled ? 'Deploying / Degraded' : 'Not Installed',
        pods,
        runtime: this.getRuntimeInfo(),
        endpoints: await this.getEndpoints({ domain, namespace: targetNamespace })
      };
    } catch {
      return {
        id: this.id,
        name: this.name,
        namespace: targetNamespace,
        installed: false,
        status: 'Not Installed',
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
        url: `${host}:8788`,
        namespace: targetNamespace,
        description: 'ARTEX traffic-capturing MITM proxy for evidence-backed findings (port 8788)'
      }
    ];
  }
}
