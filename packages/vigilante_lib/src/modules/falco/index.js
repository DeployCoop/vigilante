import { execa } from 'execa';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { BaseModule } from '../base.js';
import { execStream } from '../../utils/exec.js';
import { applyK8sTlsSecret } from '../../engine/certs.js';
import { ensureNamespace, resolveClusterContext, getKubeExecutionEnv, getModuleHelmStatus } from '../../engine/k8s.js';
import { resolveChartValuesArgs } from '../../engine/helm.js';

import {
  BUILTIN_FALCO_RULES,
  validateFalcoRule,
  simulateFalcoEvent,
  aggregateFalcoMetrics,
  evaluateFalcoSoarAction,
  renderFalcoRulesYaml
} from '../../engine/falco.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// R44: pin the vendored chart version (Chart.yaml version: 0.1.1 —
// differs from the module version 0.1.0).
export const FALCO_CHART_VERSION = '0.1.1';

export class FalcoModule extends BaseModule {
  constructor() {
    super({
      id: 'falco',
      name: 'Falco eBPF Runtime Threat Sensor',
      description: 'Cloud-native runtime threat detection and behavioral alerting powered by eBPF and Falcosidekick',
      category: 'detection',
      version: '0.1.0',
      dependencies: [],
      defaultEnabled: false
    });
    this.namespace = 'falco';
    this.tlsSecretName = 'falco-tls';
  }

  /**
   * Return built-in and active Falco detection rules
   */
  getRules() {
    return BUILTIN_FALCO_RULES;
  }

  /**
   * Validate a Falco rule definition
   */
  validateRule(ruleDef) {
    return validateFalcoRule(ruleDef);
  }

  /**
   * Simulate a Falco detection event for a given scenario
   */
  simulateEvent(scenarioId = 'shell-spawn', overrides = {}) {
    return simulateFalcoEvent(scenarioId, overrides);
  }

  /**
   * Compute aggregated metrics over Falco events
   */
  getMetrics(events = []) {
    return aggregateFalcoMetrics(events);
  }

  /**
   * Evaluate automated SOAR actions for a Falco detection
   */
  evaluateSoar(event) {
    return evaluateFalcoSoarAction(event);
  }

  /**
   * Return eBPF driver configuration and capabilities
   */
  getDriverInfo() {
    return {
      kind: 'modern_ebpf',
      driver: 'falco_modern_ebpf',
      description: 'Kernel-space ring-buffer probes without out-of-tree kernel modules',
      probeSource: 'CO-RE (Compile Once - Run Everywhere) BTF vmlinux',
      bufferCpus: 2,
      syscallCategories: ['process', 'filesystem', 'network', 'k8s_audit', 'kernel']
    };
  }

  /**
   * Install Falco into target namespace.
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
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'falco';
    const releaseName = isStandardNs ? 'falco' : `${targetNamespace}-falco`;
    const ingressHost = isStandardNs ? `falco.${domain}` : `${targetNamespace}-falco.${domain}`;

    if (onLog) onLog(`[falco] Preparing namespace '${targetNamespace}' on cluster '${clusterName}'...`);
    // AB-14/FG-1/NEW-3: resolve the named cluster ONCE, fail-closed;
    // thread ctxArgs+kubeEnv through namespace/TLS/helm. Provider
    // may arrive top-level or in options (AB-15).
    const resolvedProvider = provider || options?.provider || null;
    const kubeEnv = getKubeExecutionEnv();
    const { ctxArgs, context: kubeContext } = await resolveClusterContext(clusterName, resolvedProvider, kubeEnv);
    await ensureNamespace(targetNamespace, { onLog, clusterName, provider: resolvedProvider, ctxArgs, kubeEnv, requireContext: true });

    if (certPath && keyPath) {
      if (onLog) onLog(`[falco] Injecting mkcert TLS secret '${targetTlsSecret}' into namespace '${targetNamespace}'...`);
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
    if (onLog) onLog(`[falco] Deploying Falco eBPF sensor '${releaseName}' (${enableIngress ? `UI Ingress: https://${ingressHost}` : 'ingress disabled, opt-in via options.enableIngress'})...`);
    const chartPath = path.join(__dirname, 'charts', 'falco');
    const defaultValues = path.join(__dirname, 'values', 'falco.yaml');

    const valuesArgs = await resolveChartValuesArgs({
      moduleId: this.id,
      chartName: 'falco',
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
        '--version', FALCO_CHART_VERSION,
        '--namespace', targetNamespace,
        '--kube-context', kubeContext,
        ...valuesArgs,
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
      onLog(`[falco] Successfully deployed Falco in namespace '${targetNamespace}'!${enableIngress ? ` Ingress: https://${ingressHost}` : ' Ingress disabled (opt-in via options.enableIngress).'}`);
    }
  }

  /**
   * Uninstall Falco.
   */
  async uninstall({ clusterName = 'vigilante-dev', namespace = null, onLog = null, deleteNamespace = false, provider = null, options = {} } = {}) {
    const targetNamespace = namespace || this.namespace;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'falco';
    const releaseName = isStandardNs ? 'falco' : `${targetNamespace}-falco`;
    // AB-14: resolve the named cluster first, fail-closed; uninstall
    // failures propagate (never swallowed as success).
    const resolvedProvider = provider || options?.provider || null;
    const kubeEnv = getKubeExecutionEnv();
    const { ctxArgs, context: kubeContext } = await resolveClusterContext(clusterName, resolvedProvider, kubeEnv);
    const errors = [];
    const steps = { helm: 'pending', namespace: 'skipped' };
    if (onLog) onLog(`[falco] Uninstalling from namespace '${targetNamespace}' on cluster '${clusterName}' (context '${kubeContext}')...`);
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
        if (onLog) onLog(`[falco] Deleting namespace '${targetNamespace}'...`);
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
      const err = new Error(`falco uninstall incomplete: ${errors.join('; ')}`);
      err.result = result;
      throw err;
    }
    return result;
  }

  /**
   * Check status of Falco.
   */
  async status({ domain = 'vigilante.local', clusterName = 'vigilante-dev', namespace = null, provider = null, options = {} } = {}) {
    const targetNamespace = namespace || this.namespace;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'falco';
    const releaseName = isStandardNs ? 'falco' : `${targetNamespace}-falco`;
    // CDE-9: resolver context + Helm-release installed-ness; Unknown
    // stays Unknown (installed:null), never Not Installed.
    const result = await getModuleHelmStatus({
      id: this.id,
      name: this.name,
      namespace: targetNamespace,
      releaseName,
      clusterName,
      provider: provider || options?.provider || null,
      labelSelector: 'app.kubernetes.io/name=falco',
      endpoints: await this.getEndpoints({ domain, namespace: targetNamespace }).catch(() => [])
    });
    return { ...result,  endpoints: result.installed ? result.endpoints : [] };
  }

  /**
   * List listener endpoints and web ingress for Falco.
   */
  async getEndpoints({ domain = 'vigilante.local', namespace = null, options = {} } = {}) {
    const targetNamespace = namespace || this.namespace;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'falco';
    const webUrl = isStandardNs ? `https://falco.${domain}` : `https://${targetNamespace}-falco.${domain}`;

    return [
      // UI ingress is opt-in; listing it when off fabricates an endpoint.
      ...(options?.enableIngress === true ? [{
        name: `Falcosidekick UI (${targetNamespace})`,
        url: webUrl,
        namespace: targetNamespace,
        description: 'Falcosidekick runtime alert visualization dashboard'
      }] : []),
      {
        name: `Falcosidekick Event Endpoint (Internal, ${targetNamespace})`,
        url: `falco.${targetNamespace}.svc.cluster.local:2801`,
        namespace: targetNamespace,
        description: 'Internal HTTP event sink for Falco security events'
      }
    ];
  }
}
