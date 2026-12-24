import { execa } from 'execa';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { BaseModule } from '../base.js';
import { execStream } from '../../utils/exec.js';
import { applyK8sTlsSecret } from '../../engine/certs.js';
import { ensureNamespace, getClusterContextArgs, getKubeExecutionEnv, resolveClusterContext, getModuleHelmStatus } from '../../engine/k8s.js';
import { resolveChartValuesArgs } from '../../engine/helm.js';
import {
  REDAIRANGE_SCENARIOS,
  listRedAiRangeScenarios,
  evaluateAiAttackTelemetry,
  validateStackComposeYaml
} from '../../engine/redairange.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// R44: pin the vendored chart version (Chart.yaml version: 0.1.0).
export const REDAIRANGE_CHART_VERSION = '0.1.0';

export class RedAiRangeModule extends BaseModule {
  constructor() {
    super({
      id: 'redairange',
      name: 'RedAiRange (AI Red Teaming Cyber Range)',
      description: 'Containerized AI/ML red teaming, adversarial security lab, and AI-CTF range backed by an isolated Docker-in-Docker (DinD) sidecar',
      category: 'ai-redteam',
      version: '0.1.0',
      dependencies: [],
      defaultEnabled: false
    });
    this.namespace = 'redairange';
    this.tlsSecretName = 'redairange-tls';
  }

  /**
   * Return isolated DinD runtime architecture & security guardrail metadata.
   */
  getRuntimeInfo() {
    return {
      mode: 'k8s-isolated-dind',
      hostDockerSocketMounted: false,
      socketTransport: 'unix:///var/run/dind/docker.sock',
      appImage: 'erdemozgen/redairange:1.2.0', // R44 (#74): exact tag `1` resolved to (sha256:370666fd...)
      dindImage: 'docker:27.5.1-dind', // R44 (#74): exact tag 27-dind resolved to (sha256:aa3df78e...)
      uiPort: 5002,
      stacksDir: '/opt/stacks',
      scenarioPorts: [11000, 11001, 11002, 11003, 11004, 11005, 11006],
      supportedProviders: ['k3d', 'k3s'],
      license: 'MIT',
      upstreamRepo: 'https://github.com/ErdemOzgen/RedAiRange'
    };
  }

  getScenarios(filters = {}) {
    return listRedAiRangeScenarios(filters);
  }

  validateCompose(rawYaml) {
    return validateStackComposeYaml(rawYaml);
  }

  evaluateTelemetry(scenarioId) {
    return evaluateAiAttackTelemetry(scenarioId);
  }

  /**
   * Install RedAiRange + isolated DinD sidecar into target Kubernetes namespace (k3d or k3s).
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
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'redairange';
    const releaseName = isStandardNs ? 'redairange' : `${targetNamespace}-redairange`;
    const ingressHost = isStandardNs ? `redairange.${domain}` : `${targetNamespace}-redairange.${domain}`;

    if (onLog) {
      onLog(`[redairange] Preparing namespace '${targetNamespace}' on cluster '${clusterName}' (${options?.enableDind === true ? 'privileged DinD sidecar explicitly enabled, zero host docker.sock' : 'DinD sidecar disabled — opt in with options.enableDind'})...`);
    }
    // AB-14/FG-1/NEW-3: resolve the named cluster ONCE, fail-closed;
    // thread ctxArgs+kubeEnv through namespace/TLS/helm. Provider
    // may arrive top-level or in options (AB-15).
    const resolvedProvider = provider || options?.provider || null;
    const kubeEnv = getKubeExecutionEnv();
    const { ctxArgs, context: kubeContext } = await resolveClusterContext(clusterName, resolvedProvider, kubeEnv);
    await ensureNamespace(targetNamespace, { onLog, clusterName, provider: resolvedProvider, ctxArgs, kubeEnv, requireContext: true });

    if (certPath && keyPath) {
      if (onLog) {
        onLog(`[redairange] Injecting mkcert TLS secret '${targetTlsSecret}' into namespace '${targetNamespace}'...`);
      }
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

    if (onLog) {
      onLog(`[redairange] Deploying RedAiRange '${releaseName}' (Ingress: https://${ingressHost})...`);
    }

    const chartPath = path.join(__dirname, 'charts', 'redairange');
    const defaultValues = path.join(__dirname, 'values', 'redairange.yaml');

    const valuesArgs = await resolveChartValuesArgs({
      moduleId: this.id,
      chartName: 'redairange',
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
        'upgrade', '--install', '--wait', '--timeout', options?.timeout || '10m',
        releaseName, chartPath,
        '--version', REDAIRANGE_CHART_VERSION,
        '--namespace', targetNamespace,
        '--kube-context', kubeContext,
        ...valuesArgs,
        // FG-17: privileged DinD is opt-in only. Without the explicit
        // option the sidecar is forced off, overriding chart/values
        // defaults; with it, the chart's acknowledge gate is satisfied.
        '--set', `dind.enabled=${options?.enableDind === true}`,
        '--set', `dind.acknowledgePrivileged=${options?.enableDind === true}`,
        '--set', `ingress.hosts[0].host=${ingressHost}`,
        '--set', `ingress.tls[0].secretName=${targetTlsSecret}`,
        '--set', `ingress.tls[0].hosts[0]=${ingressHost}`
      ];

      await execStream('helm', helmArgs, { onLog, env: kubeEnv });
    } finally {
      await valuesArgs.cleanup();
    }

    if (onLog) {
      onLog(`[redairange] Successfully deployed RedAiRange in namespace '${targetNamespace}'! Ingress: https://${ingressHost}`);
      onLog(`[redairange] Seeded ${REDAIRANGE_SCENARIOS.length} starter AI red-teaming scenarios in isolated DinD stack volume (/opt/stacks).`);
    }
  }

  /**
   * Uninstall RedAiRange and clean up isolated DinD resources & PVCs.
   */
  async uninstall({ clusterName = 'vigilante-dev', namespace = null, onLog = null, deleteNamespace = false, provider = null, options = {} } = {}) {
    const targetNamespace = namespace || this.namespace;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'redairange';
    const releaseName = isStandardNs ? 'redairange' : `${targetNamespace}-redairange`;
    // AB-14: resolve the named cluster first, fail-closed; uninstall
    // failures propagate (never swallowed as success).
    const resolvedProvider = provider || options?.provider || null;
    const kubeEnv = getKubeExecutionEnv();
    const { ctxArgs, context: kubeContext } = await resolveClusterContext(clusterName, resolvedProvider, kubeEnv);
    const errors = [];
    const steps = { helm: 'pending', namespace: 'skipped' };
    if (onLog) onLog(`[redairange] Uninstalling from namespace '${targetNamespace}' on cluster '${clusterName}' (context '${kubeContext}')...`);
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

    try {
      await execa('kubectl', [...ctxArgs, 'delete', 'pvc', '-n', targetNamespace,
        '-l', 'app.kubernetes.io/name=redairange', '--ignore-not-found=true'], { env: kubeEnv });
      steps.pvc = 'done';
    } catch (err) {
      steps.pvc = 'failed';
      errors.push(`PVC delete failed: ${err.message}`);
    }
    if (deleteNamespace && targetNamespace !== 'default' && targetNamespace !== 'kube-system') {
      if (steps.helm === 'failed') {
        steps.namespace = 'skipped-helm-failed';
      } else {
        if (onLog) onLog(`[redairange] Deleting namespace '${targetNamespace}'...`);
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
      const err = new Error(`redairange uninstall incomplete: ${errors.join('; ')}`);
      err.result = result;
      throw err;
    }
    return result;
  }

  /**
   * Check deployment status of RedAiRange (supports both k3d and k3s contexts).
   */
  async status({ domain = 'vigilante.local', clusterName = 'vigilante-dev', namespace = null, provider = null, options = {} } = {}) {
    const targetNamespace = namespace || this.namespace;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'redairange';
    const releaseName = isStandardNs ? 'redairange' : `${targetNamespace}-redairange`;
    // CDE-9: resolver context + Helm-release installed-ness; Unknown
    // stays Unknown (installed:null), never Not Installed.
    const result = await getModuleHelmStatus({
      id: this.id,
      name: this.name,
      namespace: targetNamespace,
      releaseName,
      clusterName,
      provider: provider || options?.provider || null,
      labelSelector: 'app.kubernetes.io/name=redairange',
      endpoints: await this.getEndpoints({ domain, namespace: targetNamespace }).catch(() => [])
    });
    return { ...result, runtime: this.getRuntimeInfo(), endpoints: result.installed ? result.endpoints : [] };
  }

  /**
   * List accessible web dashboard and internal scenario endpoints for RedAiRange.
   */
  async getEndpoints({ domain = 'vigilante.local', namespace = null } = {}) {
    const targetNamespace = namespace || this.namespace;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'redairange';
    const webUrl = isStandardNs ? `https://redairange.${domain}` : `https://${targetNamespace}-redairange.${domain}`;
    const serviceHost = `redairange.${targetNamespace}.svc.cluster.local`;

    return [
      {
        name: `RedAiRange Web Console (${targetNamespace})`,
        url: webUrl,
        namespace: targetNamespace,
        description: 'RedAiRange AI red-teaming stack orchestrator, console & session recorder (port 5002)'
      },
      {
        name: `RedAiRange Internal Service (${targetNamespace})`,
        url: `http://${serviceHost}:5002`,
        namespace: targetNamespace,
        description: 'Cluster-internal HTTP/WebSocket endpoint for RedAiRange dashboard'
      },
      {
        name: `Adversarial Playground / Jupyter Gateway (${targetNamespace})`,
        url: `http://${serviceHost}:11000`,
        namespace: targetNamespace,
        description: 'Internal gateway for spawned Jupyter & AI scenario target ports (11000-11006)'
      }
    ];
  }
}
