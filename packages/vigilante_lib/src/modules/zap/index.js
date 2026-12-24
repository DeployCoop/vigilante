import { execa } from 'execa';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { BaseModule } from '../base.js';
import { execStream } from '../../utils/exec.js';
import { applyK8sTlsSecret } from '../../engine/certs.js';
import { ensureNamespace, resolveClusterContext, getKubeExecutionEnv, getModuleHelmStatus } from '../../engine/k8s.js';
import { resolveChartValuesArgs } from '../../engine/helm.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// R44: pin the vendored chart version (Chart.yaml version: 0.1.0).
export const ZAP_CHART_VERSION = '0.1.0';

export class ZAPModule extends BaseModule {
  constructor() {
    super({
      id: 'zap',
      name: 'OWASP ZAP DAST Scanner Daemon',
      description: 'OWASP Zed Attack Proxy web vulnerability scanner with active crawler and REST API',
      category: 'recon',
      version: '0.1.0',
      dependencies: [],
      defaultEnabled: false
    });
    this.namespace = 'zap';
    this.tlsSecretName = 'zap-tls';
  }

  /**
   * Install ZAP into target namespace.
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
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'zap';
    const releaseName = isStandardNs ? 'zap' : `${targetNamespace}-zap`;
    const ingressHost = isStandardNs ? `zap.${domain}` : `${targetNamespace}-zap.${domain}`;

    if (onLog) onLog(`[zap] Preparing namespace '${targetNamespace}' on cluster '${clusterName}'...`);
    // AB-14/FG-1/NEW-3: resolve the named cluster ONCE, fail-closed;
    // thread ctxArgs+kubeEnv through namespace/TLS/helm. Provider
    // may arrive top-level or in options (AB-15).
    const resolvedProvider = provider || options?.provider || null;
    const kubeEnv = getKubeExecutionEnv();
    const { ctxArgs, context: kubeContext } = await resolveClusterContext(clusterName, resolvedProvider, kubeEnv);
    await ensureNamespace(targetNamespace, { onLog, clusterName, provider: resolvedProvider, ctxArgs, kubeEnv, requireContext: true });

    if (certPath && keyPath) {
      if (onLog) onLog(`[zap] Injecting TLS secret '${targetTlsSecret}' into namespace '${targetNamespace}'...`);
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

    const enableIngress = options?.enableIngress === true;
    if (onLog) onLog(`[zap] Deploying OWASP ZAP Daemon '${releaseName}' (${enableIngress ? `Ingress: https://${ingressHost}` : 'ingress disabled, opt-in via options.enableIngress'})...`);
    const chartPath = path.join(__dirname, 'charts', 'zap');
    const defaultValues = path.join(__dirname, 'values', 'zap.yaml');

    const valuesArgs = await resolveChartValuesArgs({
      moduleId: this.id,
      chartName: 'zap',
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
      const helmArgs = [
        'upgrade', '--install', '--wait', releaseName, chartPath,
        '--version', ZAP_CHART_VERSION,
        '--namespace', targetNamespace,
        '--kube-context', kubeContext,
        ...valuesArgs,
        // D-2: ingress is opt-in (options.enableIngress === true); the
        // chart + values/zap.yaml default it off because the ZAP API can
        // launch scans against arbitrary targets.
        '--set', `ingress.enabled=${enableIngress}`,
        ...(enableIngress ? [
          '--set', `ingress.hosts[0].host=${ingressHost}`,
          '--set', `ingress.tls[0].secretName=${targetTlsSecret}`,
          '--set', `ingress.tls[0].hosts[0]=${ingressHost}`
        ] : [])
      ];

      await execStream('helm', helmArgs, { onLog, env: kubeEnv });
    } finally {
      await valuesArgs.cleanup();
    }

    if (onLog) {
      onLog(`[zap] Successfully deployed OWASP ZAP in namespace '${targetNamespace}'!${enableIngress ? ` Ingress: https://${ingressHost}` : ' Ingress disabled (opt-in via options.enableIngress).'}`);
      // D-2: API key is required (no disablekey); chart generates it
      // into Secret '<release>-api' unless api.key/api.existingSecret
      // was set via custom values. Callers send it as X-ZAP-API-Key.
      onLog(`[zap] ZAP API key required: retrieve the generated key with: kubectl get secret ${releaseName}-api -n ${targetNamespace} -o jsonpath='{.data.api-key}' | base64 -d  (send it as the X-ZAP-API-Key header; if api.existingSecret was set via custom values, read that Secret instead).`);
    }
  }

  /**
   * Uninstall ZAP.
   */
  async uninstall({ clusterName = 'vigilante-dev', namespace = null, onLog = null, deleteNamespace = false, provider = null, options = {} } = {}) {
    const targetNamespace = namespace || this.namespace;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'zap';
    const releaseName = isStandardNs ? 'zap' : `${targetNamespace}-zap`;
    // AB-14: resolve the named cluster first, fail-closed; uninstall
    // failures propagate (never swallowed as success).
    const resolvedProvider = provider || options?.provider || null;
    const kubeEnv = getKubeExecutionEnv();
    const { ctxArgs, context: kubeContext } = await resolveClusterContext(clusterName, resolvedProvider, kubeEnv);
    const errors = [];
    const steps = { helm: 'pending', namespace: 'skipped' };
    if (onLog) onLog(`[zap] Uninstalling from namespace '${targetNamespace}' on cluster '${clusterName}' (context '${kubeContext}')...`);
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
        if (onLog) onLog(`[zap] Deleting namespace '${targetNamespace}'...`);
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
      const err = new Error(`zap uninstall incomplete: ${errors.join('; ')}`);
      err.result = result;
      throw err;
    }
    return result;
  }

  /**
   * Check status of ZAP.
   */
  async status({ domain = 'vigilante.local', clusterName = 'vigilante-dev', namespace = null, provider = null, options = {} } = {}) {
    const targetNamespace = namespace || this.namespace;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'zap';
    const releaseName = isStandardNs ? 'zap' : `${targetNamespace}-zap`;
    // CDE-9: resolver context + Helm-release installed-ness; Unknown
    // stays Unknown (installed:null), never Not Installed.
    const result = await getModuleHelmStatus({
      id: this.id,
      name: this.name,
      namespace: targetNamespace,
      releaseName,
      clusterName,
      provider: provider || options?.provider || null,
      
      endpoints: await this.getEndpoints({ domain, namespace: targetNamespace, options }).catch(() => [])
    });
    return { ...result,  endpoints: result.installed ? result.endpoints : [] };
  }

  /**
   * List endpoints for ZAP.
   */
  async getEndpoints({ domain = 'vigilante.local', namespace = null, options = {} } = {}) {
    // D-2: ingress is opt-in; listing the URL when it is off fabricates
    // an endpoint that does not exist.
    if (options?.enableIngress !== true) return [];
    const targetNamespace = namespace || this.namespace;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'zap';
    const webUrl = isStandardNs ? `https://zap.${domain}` : `https://${targetNamespace}-zap.${domain}`;

    return [
      {
        name: `OWASP ZAP Web UI & REST API (${targetNamespace})`,
        url: webUrl,
        namespace: targetNamespace,
        description: 'OWASP ZAP web proxy interface and automated scanner API'
      }
    ];
  }
}
