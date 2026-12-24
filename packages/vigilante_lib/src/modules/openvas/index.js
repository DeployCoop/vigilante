import { execa } from 'execa';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import fs from 'node:fs/promises';
import crypto from 'node:crypto';
import os from 'node:os';
import { BaseModule } from '../base.js';
import { execStream } from '../../utils/exec.js';
import { applyK8sTlsSecret } from '../../engine/certs.js';
import { ensureNamespace, resolveClusterContext, getKubeExecutionEnv, getModuleHelmStatus } from '../../engine/k8s.js';
import { resolveChartValuesArgs } from '../../engine/helm.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// R44: pin the vendored chart version (Chart.yaml version: 1.0.0 —
// differs from the module version 24.10.0, which tracks the scanner).
export const OPENVAS_CHART_VERSION = '1.0.0';

/**
 * FG-2/NEW-3: resolve OpenVAS admin + Postgres credentials. Reuses
 * the existing `<release>-admin` Secret on reinstall (rotation
 * refused unless explicitly allowed — Postgres PVC desync), else
 * generates fresh random values. Values are never logged/returned.
 */
async function resolveOpenvasCredentials({ namespace, releaseName, ctxArgs, kubeEnv, options = {}, onLog = null }) {
  const secretName = `${releaseName}-admin`;
  const provided = {
    adminUsername: options.adminUsername || 'admin',
    adminPassword: options.adminPassword || null,
    postgresPassword: options.postgresPassword || null
  };
  try {
    const { stdout } = await execa('kubectl',
      [...ctxArgs, 'get', 'secret', secretName, '-n', namespace, '-o', 'json'],
      { env: kubeEnv });
    const data = JSON.parse(stdout).data || {};
    const fromSecret = (key) => (data[key] ? Buffer.from(data[key], 'base64').toString('utf8') : null);
    const existing = {
      adminUsername: fromSecret('username'),
      adminPassword: fromSecret('password'),
      postgresPassword: fromSecret('postgresPassword')
    };
    if (existing.adminPassword && existing.postgresPassword) {
      const differs =
        (provided.adminPassword && provided.adminPassword !== existing.adminPassword) ||
        (provided.postgresPassword && provided.postgresPassword !== existing.postgresPassword);
      if (differs && options.allowCredentialRotation !== true) {
        throw new Error(
          'Provided OpenVAS credentials differ from the existing Secret; refusing silent rotation ' +
          '(Postgres PVC password would desync). Pass options.allowCredentialRotation=true only after rotating the database password.'
        );
      }
      if (onLog) onLog(`[openvas] Reusing existing credentials from Secret '${secretName}' (values never printed).`);
      return {
        adminUsername: provided.adminUsername || existing.adminUsername || 'admin',
        adminPassword: provided.adminPassword || existing.adminPassword,
        postgresPassword: provided.postgresPassword || existing.postgresPassword,
        generated: false
      };
    }
    throw new Error(`OpenVAS Secret '${secretName}' exists but is incomplete; delete it or pass adminPassword and postgresPassword via options.`);
  } catch (err) {
    if (!/notfound|not found/i.test(`${err.stderr || ''} ${err.message || ''}`)) throw err;
    if (onLog) onLog('[openvas] Generating fresh admin/Postgres credentials (values never printed).');
    return {
      adminUsername: provided.adminUsername,
      adminPassword: provided.adminPassword || crypto.randomBytes(24).toString('base64url'),
      postgresPassword: provided.postgresPassword || crypto.randomBytes(24).toString('base64url'),
      generated: true
    };
  }
}

export class OpenVASModule extends BaseModule {
  constructor() {
    super({
      id: 'openvas',
      name: 'OpenVAS / Greenbone Community Edition',
      description: 'Greenbone Vulnerability Management (GVM) Suite with OpenVAS Scanner, GSAD Web UI & GMP API',
      category: 'scanner',
      version: '24.10.0',
      dependencies: [],
      defaultEnabled: false
    });
    this.namespace = 'openvas';
    this.tlsSecretName = 'openvas-tls';
  }

  /**
   * Install OpenVAS / Greenbone Community Edition into target namespace
   */
  async install({
    domain = 'vigilante.local',
    certPath = null,
    keyPath = null,
    clusterName = 'vigilante-dev',
    namespace = null,
    onLog = null,
    provider = null,
    options = {}
  } = {}) {
    const targetNamespace = namespace || options?.namespace || this.namespace;
    const targetTlsSecret = `${targetNamespace}-tls`;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'openvas';
    const releaseName = isStandardNs ? 'openvas' : `${targetNamespace}-openvas`;
    const ingressHost = isStandardNs ? `openvas.${domain}` : `${targetNamespace}-openvas.${domain}`;

    if (onLog) onLog(`[openvas] Preparing namespace '${targetNamespace}' on cluster '${clusterName}'...`);

    // 1. Ensure target namespace exists safely
    // AB-14/FG-1/NEW-3: resolve the named cluster ONCE, fail-closed;
    // thread ctxArgs+kubeEnv through namespace/TLS/helm. Provider
    // may arrive top-level or in options (AB-15).
    const resolvedProvider = provider || options?.provider || null;
    const kubeEnv = getKubeExecutionEnv();
    const { ctxArgs, context: kubeContext } = await resolveClusterContext(clusterName, resolvedProvider, kubeEnv);
    await ensureNamespace(targetNamespace, { onLog, clusterName, provider: resolvedProvider, ctxArgs, kubeEnv, requireContext: true });

    // 2. Inject TLS secret for Ingress
    if (certPath && keyPath) {
      if (onLog) onLog(`[openvas] Injecting mkcert TLS secret '${targetTlsSecret}' into namespace '${targetNamespace}'...`);
      await applyK8sTlsSecret({
        namespace: targetNamespace,
        secretName: targetTlsSecret,
        certPath,
        keyPath,
        clusterName,
        provider: resolvedProvider,
        ctxArgs,
        kubeEnv,
        requireContext: true
      });
    }

    // 3. Resolve Helm Chart Values
    if (onLog) onLog(`[openvas] Deploying Greenbone Community Edition '${releaseName}' (Ingress: https://${ingressHost})...`);
    const openvasChartPath = path.join(__dirname, 'charts', 'openvas');
    const openvasDefaultValues = path.join(__dirname, 'values', 'openvas.yaml');

    const openvasValuesArgs = await resolveChartValuesArgs({
      moduleId: this.id,
      chartName: 'openvas',
      defaultValuesPath: openvasDefaultValues,
      customValuesPath: options?.customValuesPath || options?.values,
      customValuesDir: options?.customValuesDir || options?.valuesDir,
      domain,
      tlsSecretName: targetTlsSecret,
      namespace: targetNamespace,
      clusterName,
      onLog
    });
    try {
      // FG-2: credentials via a generated 0600 override values file
      // (never --set: visible in ps/logs; never logged or returned).
      const creds = await resolveOpenvasCredentials({
        namespace: targetNamespace, releaseName, ctxArgs, kubeEnv, options, onLog
      });
      const overrideDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-openvas-'));
      const overridePath = path.join(overrideDir, 'credentials.yaml');
      await fs.writeFile(overridePath, [
        '# Generated by vigilante at install time. Do not commit/print.',
        'admin:',
        `  username: ${JSON.stringify(creds.adminUsername)}`,
        `  password: ${JSON.stringify(creds.adminPassword)}`,
        'psgvm:',
        `  password: ${JSON.stringify(creds.postgresPassword)}`,
        ''
      ].join('\n'), { mode: 0o600 });
      try {
        const helmArgs = [
          'upgrade', '--install', releaseName, openvasChartPath,
          '--version', OPENVAS_CHART_VERSION,
          '--namespace', targetNamespace,
          '--kube-context', kubeContext,
          '--timeout', options?.timeout || '10m',
          ...openvasValuesArgs,
          '--values', overridePath,
          // FG-2: ingress opt-in only.
          '--set', `ingress.enabled=${options?.enableIngress === true}`
        ];
        await execStream('helm', helmArgs, { onLog, env: kubeEnv });
      } finally {
        await fs.rm(overrideDir, { recursive: true, force: true });
      }
    } finally {
      await openvasValuesArgs.cleanup();
    }
    if (onLog) {
      onLog(`[openvas] Successfully deployed OpenVAS / Greenbone in namespace '${targetNamespace}'!${options?.enableIngress === true ? ` Ingress: https://${ingressHost}` : ' Ingress disabled (opt-in via options.enableIngress).'}`);
      onLog('[openvas] Admin credentials are stored in the cluster Secret and are not printed; retrieve them via getCredentials with cluster:write authorization.');
    }
    return { success: true, namespace: targetNamespace, releaseName, clusterName, context: kubeContext, credentialsGenerated: creds.generated };
  }

  /**
   * Uninstall OpenVAS and optionally clean up namespace
   */
  async uninstall({ clusterName = 'vigilante-dev', namespace = null, onLog = null, deleteNamespace = false, provider = null, options = {} } = {}) {
    const targetNamespace = namespace || this.namespace;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'openvas';
    const releaseName = isStandardNs ? 'openvas' : `${targetNamespace}-openvas`;
    // AB-14: resolve the named cluster first, fail-closed; uninstall
    // failures propagate (never swallowed as success).
    const resolvedProvider = provider || options?.provider || null;
    const kubeEnv = getKubeExecutionEnv();
    const { ctxArgs, context: kubeContext } = await resolveClusterContext(clusterName, resolvedProvider, kubeEnv);
    const errors = [];
    const steps = { helm: 'pending', namespace: 'skipped' };
    if (onLog) onLog(`[openvas] Uninstalling from namespace '${targetNamespace}' on cluster '${clusterName}' (context '${kubeContext}')...`);
    try {
      await execa('helm', ['uninstall', releaseName, '-n', targetNamespace, '--kube-context', kubeContext], { env: kubeEnv });
      steps.helm = 'done';
    } catch (err) {
      if (/release: not found|not found/i.test(`${err.stderr || ''} ${err.message || ''}`)) {
        steps.helm = 'absent';
      } else {
        steps.helm = 'failed';
        errors.push(`helm uninstall failed: ${err.message}`);
      }
    }
    if (deleteNamespace && targetNamespace !== 'default' && targetNamespace !== 'kube-system') {
      if (steps.helm === 'failed') {
        steps.namespace = 'skipped-helm-failed';
      } else {
        if (onLog) onLog(`[openvas] Deleting namespace '${targetNamespace}'...`);
        try {
          await execa('kubectl', [...ctxArgs, 'delete', 'namespace', targetNamespace, '--timeout=60s'], { env: kubeEnv });
          steps.namespace = 'done';
        } catch (err) {
          if (/notfound|not found/i.test(`${err.stderr || ''} ${err.message || ''}`)) {
            steps.namespace = 'absent';
          } else {
            steps.namespace = 'failed';
            errors.push(`namespace delete failed: ${err.message}`);
          }
        }
      }
    }
    const result = { success: errors.length === 0, ok: errors.length === 0, namespace: targetNamespace, releaseName, clusterName, context: kubeContext, steps, errors };
    if (errors.length) {
      const err = new Error(`openvas uninstall incomplete: ${errors.join('; ')}`);
      err.result = result;
      throw err;
    }
    return result;
  }

  /**
   * Check status of OpenVAS components
   */
  async status({ domain = 'vigilante.local', clusterName = 'vigilante-dev', namespace = null, provider = null, options = {} } = {}) {
    const targetNamespace = namespace || this.namespace;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'openvas';
    const releaseName = isStandardNs ? 'openvas' : `${targetNamespace}-openvas`;
    // CDE-9: resolver context + Helm-release installed-ness; Unknown
    // stays Unknown (installed:null), never Not Installed.
    const result = await getModuleHelmStatus({
      id: this.id,
      name: this.name,
      namespace: targetNamespace,
      releaseName,
      clusterName,
      provider: provider || options?.provider || null,
      labelSelector: 'app.kubernetes.io/name=openvas',
      endpoints: await this.getEndpoints({ domain, namespace: targetNamespace }).catch(() => [])
    });
    return { ...result,  endpoints: result.installed ? result.endpoints : [] };
  }

  /**
   * Retrieve administrative credentials from the OpenVAS secret
   */
  async getCredentials({ clusterName = 'vigilante-dev', namespace = null, provider = null, options = {} } = {}) {
    const targetNamespace = namespace || this.namespace;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'openvas';
    const secretName = `${isStandardNs ? 'openvas' : `${targetNamespace}-openvas`}-admin`;
    // NEW-3: resolver context (never hardcoded k3d-); this explicit
    // credential read is the ONLY path that returns the password —
    // install/status never log or return it.
    const kubeEnv = getKubeExecutionEnv();
    const { ctxArgs } = await resolveClusterContext(clusterName, provider || options?.provider || null, kubeEnv);
    try {
      const { stdout: b64Data } = await execa('kubectl', [
        ...ctxArgs,
        'get', 'secret', secretName,
        '-n', targetNamespace,
        '--request-timeout=5s',
        '-o', 'jsonpath={.data.username}|{.data.password}'
      ], { env: kubeEnv });

      if (!b64Data || !b64Data.includes('|')) return null;
      const [b64User, b64Pass] = b64Data.split('|');
      return {
        username: Buffer.from(b64User, 'base64').toString('utf8'),
        password: Buffer.from(b64Pass, 'base64').toString('utf8')
      };
    } catch {
      return null;
    }
  }

  /**
   * List endpoints for OpenVAS / Greenbone Community Edition
   */
  async getEndpoints({ domain = 'vigilante.local', namespace = null } = {}) {
    const targetNamespace = namespace || this.namespace;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'openvas';
    const webUrl = isStandardNs ? `https://openvas.${domain}` : `https://${targetNamespace}-openvas.${domain}`;
    const gvmUrl = isStandardNs ? `https://gvm.${domain}` : `https://${targetNamespace}-gvm.${domain}`;

    return [
      {
        name: `Greenbone Security Assistant (GSAD, ${targetNamespace})`,
        url: webUrl,
        namespace: targetNamespace,
        description: 'Greenbone web interface for vulnerability audits, scan management & CVE reports'
      },
      {
        name: `GVM Ingress Alias (${targetNamespace})`,
        url: gvmUrl,
        namespace: targetNamespace,
        description: 'Direct alias for Greenbone Vulnerability Management Web UI'
      },
      {
        name: `OpenVAS Daemon API (Internal, ${targetNamespace})`,
        url: `http://openvas-service.${targetNamespace}.svc.cluster.local:81`,
        namespace: targetNamespace,
        description: 'OpenVAS REST API daemon for vulnerability checks and scanner control'
      },
      {
        name: `GSAD Web Service (Internal, ${targetNamespace})`,
        url: `http://openvas-service.${targetNamespace}.svc.cluster.local:9392`,
        namespace: targetNamespace,
        description: 'Internal HTTP service for GSAD web console'
      }
    ];
  }
}
