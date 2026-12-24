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
export const SURICATA_CHART_VERSION = '0.1.0';

export class SuricataModule extends BaseModule {
  constructor() {
    super({
      id: 'suricata',
      name: 'Suricata Network IDS/IPS & Threat Engine',
      description: 'High-performance real-time network security monitoring, IDS/IPS, and signature threat detection',
      category: 'detection',
      version: '0.1.0',
      dependencies: [],
      defaultEnabled: false
    });
    this.namespace = 'suricata';
    this.tlsSecretName = 'suricata-tls';
  }

  /**
   * Install Suricata into target namespace.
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
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'suricata';
    const releaseName = isStandardNs ? 'suricata' : `${targetNamespace}-suricata`;
    const ingressHost = isStandardNs ? `suricata.${domain}` : `${targetNamespace}-suricata.${domain}`;

    if (onLog) onLog(`[suricata] Preparing namespace '${targetNamespace}' on cluster '${clusterName}'...`);
    // AB-14/FG-1/NEW-3: resolve the named cluster ONCE, fail-closed;
    // thread ctxArgs+kubeEnv through namespace/TLS/helm. Provider
    // may arrive top-level or in options (AB-15).
    const resolvedProvider = provider || options?.provider || null;
    const kubeEnv = getKubeExecutionEnv();
    const { ctxArgs, context: kubeContext } = await resolveClusterContext(clusterName, resolvedProvider, kubeEnv);
    await ensureNamespace(targetNamespace, { onLog, clusterName, provider: resolvedProvider, ctxArgs, kubeEnv, requireContext: true });

    if (certPath && keyPath) {
      if (onLog) onLog(`[suricata] Injecting TLS secret '${targetTlsSecret}' into namespace '${targetNamespace}'...`);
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

    if (onLog) onLog(`[suricata] Deploying Suricata Network IDS '${releaseName}' (Ingress: https://${ingressHost})...`);
    const chartPath = path.join(__dirname, 'charts', 'suricata');
    const defaultValues = path.join(__dirname, 'values', 'suricata.yaml');

    const valuesArgs = await resolveChartValuesArgs({
      moduleId: this.id,
      chartName: 'suricata',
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
        '--version', SURICATA_CHART_VERSION,
        '--namespace', targetNamespace,
        '--kube-context', kubeContext,
        ...valuesArgs,
        '--set', `ingress.hosts[0].host=${ingressHost}`,
        '--set', `ingress.tls[0].secretName=${targetTlsSecret}`,
        '--set', `ingress.tls[0].hosts[0]=${ingressHost}`
      ];

      await execStream('helm', helmArgs, { onLog, env: kubeEnv });
    } finally {
      await valuesArgs.cleanup();
    }

    if (onLog) {
      onLog(`[suricata] Successfully deployed Suricata in namespace '${targetNamespace}'! Ingress: https://${ingressHost}`);
    }
  }

  /**
   * Uninstall Suricata.
   */
  async uninstall({ clusterName = 'vigilante-dev', namespace = null, onLog = null, deleteNamespace = false, provider = null, options = {} } = {}) {
    const targetNamespace = namespace || this.namespace;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'suricata';
    const releaseName = isStandardNs ? 'suricata' : `${targetNamespace}-suricata`;
    // AB-14: resolve the named cluster first, fail-closed; uninstall
    // failures propagate (never swallowed as success).
    const resolvedProvider = provider || options?.provider || null;
    const kubeEnv = getKubeExecutionEnv();
    const { ctxArgs, context: kubeContext } = await resolveClusterContext(clusterName, resolvedProvider, kubeEnv);
    const errors = [];
    const steps = { helm: 'pending', namespace: 'skipped' };
    if (onLog) onLog(`[suricata] Uninstalling from namespace '${targetNamespace}' on cluster '${clusterName}' (context '${kubeContext}')...`);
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
        if (onLog) onLog(`[suricata] Deleting namespace '${targetNamespace}'...`);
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
      const err = new Error(`suricata uninstall incomplete: ${errors.join('; ')}`);
      err.result = result;
      throw err;
    }
    return result;
  }

  /**
   * Check status of Suricata.
   */
  async status({ domain = 'vigilante.local', clusterName = 'vigilante-dev', namespace = null, provider = null, options = {} } = {}) {
    const targetNamespace = namespace || this.namespace;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'suricata';
    const releaseName = isStandardNs ? 'suricata' : `${targetNamespace}-suricata`;
    // CDE-9: resolver context + Helm-release installed-ness; Unknown
    // stays Unknown (installed:null), never Not Installed.
    const result = await getModuleHelmStatus({
      id: this.id,
      name: this.name,
      namespace: targetNamespace,
      releaseName,
      clusterName,
      provider: provider || options?.provider || null,
      
      endpoints: await this.getEndpoints({ domain, namespace: targetNamespace }).catch(() => [])
    });
    return { ...result,  endpoints: result.installed ? result.endpoints : [] };
  }

  /**
   * List endpoints for Suricata.
   */
  async getEndpoints({ domain = 'vigilante.local', namespace = null } = {}) {
    const targetNamespace = namespace || this.namespace;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'suricata';
    const webUrl = isStandardNs ? `https://suricata.${domain}` : `https://${targetNamespace}-suricata.${domain}`;

    return [
      {
        name: `Suricata Status Ingress (${targetNamespace})`,
        url: webUrl,
        namespace: targetNamespace,
        description: 'Suricata NIDS status endpoint'
      }
    ];
  }
}
