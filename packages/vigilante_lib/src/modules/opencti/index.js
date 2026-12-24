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

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const SECRET_NAME = 'opencti-credentials';

/**
 * Resolve the five OpenCTI credentials for an install.
 *
 * Precedence: explicit options win; otherwise reuse the existing
 * `opencti-credentials` Secret when it is complete; otherwise generate
 * fresh values. An existing but incomplete Secret fails closed instead of
 * silently rotating credentials (a re-install must not lock the operator
 * out of the platform). Generated credentials are NEVER printed: the old
 * code logged the admin password and token via onLog (RosieVilla R05) —
 * they now live only in the Secret, retrievable with kubectl (see the
 * install log line). The admin token is what the engine/CLI/MCP use as
 * $OPENCTI_TOKEN.
 */
async function resolveOpenCtiCredentials({ namespace, clusterName, provider, options = {}, onLog = null }) {
  const provided = {
    adminPassword: options.adminPassword || null,
    adminToken: options.adminToken || null,
    rabbitmqPassword: options.rabbitmqPassword || null,
    minioPassword: options.minioPassword || null,
    redisPassword: options.redisPassword || null
  };
  if (Object.values(provided).every(Boolean)) {
    return { ...provided, generated: false };
  }

  const kubeEnv = getKubeExecutionEnv();
  try {
    // Resolve inside the try: a context failure must not fall through to
    // generating fresh credentials (that would orphan a live Secret).
    // Non-NotFound errors rethrow below, so install fails loudly.
    const ctxArgs = await getClusterContextArgs(clusterName, provider);
    const { stdout } = await execa(
      'kubectl',
      ['get', 'secret', SECRET_NAME, '-n', namespace, '-o', 'json', ...ctxArgs],
      { env: kubeEnv }
    );
    const data = JSON.parse(stdout).data || {};
    const fromSecret = (key) => (data[key] ? Buffer.from(data[key], 'base64').toString('utf8') : null);
    const reused = {
      adminPassword: provided.adminPassword || fromSecret('OPENCTI_ADMIN_PASSWORD'),
      adminToken: provided.adminToken || fromSecret('OPENCTI_ADMIN_TOKEN'),
      rabbitmqPassword: provided.rabbitmqPassword || fromSecret('RABBITMQ_PASSWORD'),
      minioPassword: provided.minioPassword || fromSecret('MINIO_ROOT_PASSWORD'),
      redisPassword: provided.redisPassword || fromSecret('REDIS_PASSWORD')
    };
    if (Object.values(reused).every(Boolean)) {
      if (onLog) onLog(`[opencti] Reusing existing credentials from Secret '${SECRET_NAME}' in namespace '${namespace}'.`);
      return { ...reused, generated: false };
    }
    throw new Error(
      `OpenCTI Secret '${SECRET_NAME}' in namespace '${namespace}' exists but is missing credentials; ` +
      'delete it or pass adminPassword, adminToken, rabbitmqPassword, minioPassword, and redisPassword via options to regenerate'
    );
  } catch (err) {
    const msg = `${err?.stderr || ''} ${err?.message || ''}`;
    if (/NotFound|not found|does not exist/i.test(msg)) {
      const generated = {
        adminPassword: provided.adminPassword || crypto.randomBytes(18).toString('base64url'),
        adminToken: provided.adminToken || crypto.randomUUID(),
        rabbitmqPassword: provided.rabbitmqPassword || crypto.randomBytes(18).toString('base64url'),
        minioPassword: provided.minioPassword || crypto.randomBytes(18).toString('base64url'),
        redisPassword: provided.redisPassword || crypto.randomBytes(18).toString('base64url')
      };
      if (onLog) {
        onLog('[opencti] Generated fresh credentials and stored them in the opencti-credentials Secret (values are never printed).');
        onLog(`[opencti] Retrieve the admin token with: kubectl get secret ${SECRET_NAME} -n ${namespace} -o jsonpath='{.data.OPENCTI_ADMIN_TOKEN}' | base64 -d`);
      }
      return { ...generated, generated: true };
    }
    throw err;
  }
}

export class OpenCtiModule extends BaseModule {
  constructor() {
    super({
      id: 'opencti',
      name: 'OpenCTI Threat Intelligence Platform',
      description: 'Open Cyber Threat Intelligence Platform (STIX 2.1-native): indicator/observable knowledge base with a GraphQL API, backed by the OpenSearch module plus bundled Redis, RabbitMQ, and S3 storage',
      category: 'cti',
      version: '0.1.0',
      dependencies: ['opensearch'],
      defaultEnabled: false
    });
    this.namespace = 'opencti';
    this.tlsSecretName = 'opencti-tls';
  }

  /**
   * Return deployment architecture & image metadata.
   */
  getRuntimeInfo() {
    return {
      mode: 'k8s-helm',
      platformImage: 'opencti/platform:7.261127.0',
      workerImage: 'opencti/worker:7.261127.0',
      redisImage: 'redis:8.10.1',
      rabbitmqImage: 'rabbitmq:4.3.9-management', // R44 (#74): exact tag 4.3-management resolved to 2026-12-24
      s3Image: 'pgsty/silo:RELEASE.2026-11-12T00-00-00Z',
      platformPort: 8080,
      searchEngine: 'opensearch (module dependency; engine_client=opensearch)',
      searchUrl: 'http://opensearch-cluster-master.default.svc.cluster.local:9200',
      supportedProviders: ['k3d', 'k3s'],
      upstreamRepo: 'https://github.com/opencti-platform/opencti'
    };
  }

  /**
   * Install OpenCTI + worker + Redis + RabbitMQ + S3 into the target namespace.
   * Requires the opensearch module first (declared dependency).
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
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'opencti';
    const releaseName = isStandardNs ? 'opencti' : `${targetNamespace}-opencti`;
    const ingressHost = isStandardNs ? `opencti.${domain}` : `${targetNamespace}-opencti.${domain}`;

    if (onLog) {
      onLog(`[opencti] Preparing namespace '${targetNamespace}' on cluster '${clusterName}' (platform + worker + Redis + RabbitMQ + S3)...`);
    }
    await ensureNamespace(targetNamespace, { onLog });

    if (certPath && keyPath) {
      if (onLog) {
        onLog(`[opencti] Injecting mkcert TLS secret '${targetTlsSecret}' into namespace '${targetNamespace}'...`);
      }
      await applyK8sTlsSecret({
        namespace: targetNamespace,
        secretName: targetTlsSecret,
        certPath,
        keyPath
      });
    }

    const credentials = await resolveOpenCtiCredentials({ namespace: targetNamespace, clusterName, provider: options?.provider || null, options, onLog });

    if (onLog) {
      onLog(`[opencti] Deploying OpenCTI '${releaseName}' (Ingress: https://${ingressHost})...`);
    }

    const chartPath = path.join(__dirname, 'charts', 'opencti');
    const defaultValues = path.join(__dirname, 'values', 'opencti.yaml');

    const valuesArgs = await resolveChartValuesArgs({
      moduleId: this.id,
      chartName: 'opencti',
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
      // Secrets travel via a 0600 --values file, never --set (RosieVilla
      // R05): --set values are visible in `ps` and land in the exec log and
      // error messages. The file is removed in the finally below whether
      // the install succeeds or fails. YAML double-quoted strings accept
      // JSON escaping, so JSON.stringify is a safe quoter for any value.
      const secretsDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-opencti-secrets-'));
      const secretsFile = path.join(secretsDir, 'secrets.yaml');
      await fs.writeFile(
        secretsFile,
        [
          'secrets:',
          `  adminPassword: ${JSON.stringify(credentials.adminPassword)}`,
          `  adminToken: ${JSON.stringify(credentials.adminToken)}`,
          `  rabbitmqPassword: ${JSON.stringify(credentials.rabbitmqPassword)}`,
          `  minioPassword: ${JSON.stringify(credentials.minioPassword)}`,
          `  redisPassword: ${JSON.stringify(credentials.redisPassword)}`
        ].join('\n') + '\n',
        { mode: 0o600 }
      );

      // --version pins the chart (R44): the module version tracks the chart
      // version (both 0.1.0; test-modules.js Test 10 locks the invariant).
      const helmArgs = [
        'upgrade', '--install', '--wait', '--timeout', options?.timeout || '15m',
        '--version', this.version,
        releaseName, chartPath,
        '--namespace', targetNamespace,
        ...valuesArgs,
        '--values', secretsFile,
        '--set', `ingress.hosts[0].host=${ingressHost}`,
        '--set', `ingress.tls[0].secretName=${targetTlsSecret}`,
        '--set', `ingress.tls[0].hosts[0]=${ingressHost}`
      ];

      try {
        await execStream('helm', helmArgs, { onLog, env: getKubeExecutionEnv() });
      } finally {
        await fs.rm(secretsDir, { recursive: true, force: true });
      }
    } finally {
      await valuesArgs.cleanup();
    }

    if (onLog) {
      onLog(`[opencti] Successfully deployed OpenCTI in namespace '${targetNamespace}'! Ingress: https://${ingressHost}`);
      onLog(`[opencti] The admin token lives in Secret '${SECRET_NAME}' in namespace '${targetNamespace}' — use it as $OPENCTI_TOKEN for \`vigilante opencti\` / the MCP tools / the web portal.`);
    }
  }

  /**
   * Uninstall OpenCTI and clean up its PVCs.
   */
  async uninstall({
    clusterName = 'vigilante-dev',
    namespace = null,
    onLog = null,
    deleteNamespace = false,
    provider = null
  } = {}) {
    const targetNamespace = namespace || this.namespace;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'opencti';
    const releaseName = isStandardNs ? 'opencti' : `${targetNamespace}-opencti`;
    const kubeEnv = getKubeExecutionEnv();
    // Resolve lazily inside the PVC try: a context failure must not throw
    // out of best-effort uninstall. ctxArgs stays [] then, and the kubectl
    // calls below fail the same way and are ignored, as before.
    let ctxArgs = [];

    if (onLog) onLog(`[opencti] Uninstalling OpenCTI from namespace '${targetNamespace}'...`);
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
          '-l', 'app.kubernetes.io/name=opencti',
          '--ignore-not-found=true',
          ...ctxArgs
        ],
        { env: kubeEnv }
      );
    } catch {
      // Ignore if cluster unreachable
    }

    if (deleteNamespace && targetNamespace !== 'default' && targetNamespace !== 'kube-system') {
      if (onLog) onLog(`[opencti] Deleting namespace '${targetNamespace}'...`);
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
   * Check deployment status of OpenCTI (supports both k3d and k3s contexts).
   */
  async status({ domain = 'vigilante.local', clusterName = 'vigilante-dev', namespace = null, provider = null } = {}) {
    const targetNamespace = namespace || this.namespace;
    const kubeEnv = getKubeExecutionEnv();

    try {
      // Resolve inside the try so a context failure returns Not Installed
      // (the catch below) instead of throwing out of a status call.
      const ctxArgs = await getClusterContextArgs(clusterName, provider);
      const { stdout: podsJson } = await execa(
        'kubectl',
        [
          'get', 'pods',
          '-n', targetNamespace,
          '-l', 'app.kubernetes.io/name=opencti',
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
   * List accessible web dashboard and internal API endpoints for OpenCTI.
   */
  async getEndpoints({ domain = 'vigilante.local', namespace = null } = {}) {
    const targetNamespace = namespace || this.namespace;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'opencti';
    const webUrl = isStandardNs ? `https://opencti.${domain}` : `https://${targetNamespace}-opencti.${domain}`;
    const serviceHost = `opencti-platform.${targetNamespace}.svc.cluster.local`;

    return [
      {
        name: `OpenCTI Web Console (${targetNamespace})`,
        url: webUrl,
        namespace: targetNamespace,
        description: 'OpenCTI threat intelligence platform UI (port 8080)'
      },
      {
        name: `OpenCTI GraphQL API (${targetNamespace})`,
        url: `${webUrl}/graphql`,
        namespace: targetNamespace,
        description: 'OpenCTI GraphQL endpoint — the engine, CLI, and MCP tools talk to this URL with $OPENCTI_TOKEN'
      },
      {
        name: `OpenCTI Internal Service (${targetNamespace})`,
        url: `http://${serviceHost}:8080`,
        namespace: targetNamespace,
        description: 'Cluster-internal platform endpoint for the worker and connectors'
      }
    ];
  }
}
