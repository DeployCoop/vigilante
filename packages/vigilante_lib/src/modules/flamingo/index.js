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
export const FLAMINGO_CHART_VERSION = '0.1.0';
// TODO(#74): no verifiable version tag/digest for this image --
// anonymous ghcr.io token request denied 403 on 2026-12-24 (private
// or unpublished); it is expected to be built/imported locally. Pin
// to an exact tag/digest once it is published or a local digest is
// recorded at build time.
export const FLAMINGO_IMAGE = process.env.FLAMINGO_IMAGE || 'ghcr.io/joshuacox/flamingo:latest';
export const FLAMINGO_IMAGE_PINNED = /@sha256:[0-9a-f]{64}$/.test(process.env.FLAMINGO_IMAGE || ''); // L1 partial

export class FlamingoModule extends BaseModule {
  constructor() {
    super({
      id: 'flamingo',
      name: 'Flamingo Credential Harvester',
      description: 'Network credential harvester capturing credentials sprayed across SSH, HTTP/HTTPS, LDAP, DNS, FTP, and SNMP',
      category: 'recon',
      version: '0.1.0',
      dependencies: [],
      defaultEnabled: false
    });
    this.namespace = 'flamingo';
    this.tlsSecretName = 'flamingo-tls';
  }

  /**
   * Install Flamingo credential harvester into target namespace.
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
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'flamingo';
    const releaseName = isStandardNs ? 'flamingo' : `${targetNamespace}-flamingo`;
    const ingressHost = isStandardNs ? `flamingo.${domain}` : `${targetNamespace}-flamingo.${domain}`;

    if (!FLAMINGO_IMAGE_PINNED && onLog) onLog('[flamingo] WARNING: image not digest-pinned; creds default to pod stdout.');
    if (onLog) onLog(`[flamingo] Preparing namespace '${targetNamespace}' on cluster '${clusterName}'...`);

    // AB-14/FG-1/NEW-3: resolve the named cluster ONCE, fail-closed;
    // thread ctxArgs+kubeEnv through namespace/TLS/helm. Provider
    // may arrive top-level or in options (AB-15).
    const resolvedProvider = provider || options?.provider || null;
    const kubeEnv = getKubeExecutionEnv();
    const { ctxArgs, context: kubeContext } = await resolveClusterContext(clusterName, resolvedProvider, kubeEnv);
    await ensureNamespace(targetNamespace, { onLog, clusterName, provider: resolvedProvider, ctxArgs, kubeEnv, requireContext: true });

    if (certPath && keyPath) {
      if (onLog) onLog(`[flamingo] Injecting mkcert TLS secret '${targetTlsSecret}' into namespace '${targetNamespace}'...`);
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

    // Ensure local image is imported into k3d cluster if present on
    // host — only when the resolved context actually is k3d (FG-1).
    try {
      if (!kubeContext.startsWith('k3d-')) throw new Error('not a k3d context; skipping image import');
      const { stdout: imgExists } = await execa('docker', ['images', '-q', FLAMINGO_IMAGE]);
      if (imgExists && imgExists.trim()) {
        if (onLog) onLog(`[flamingo] Importing local image '${FLAMINGO_IMAGE}' into k3d cluster '${clusterName}'...`);
        await execa('k3d', ['image', 'import', FLAMINGO_IMAGE, '-c', clusterName]);
      }
    } catch {
      // Ignore if docker or k3d is not available in environment
    }

    if (onLog) onLog(`[flamingo] Deploying Flamingo Credential Harvester '${releaseName}' (Ingress: https://${ingressHost})...`);
    const chartPath = path.join(__dirname, 'charts', 'flamingo');
    const defaultValues = path.join(__dirname, 'values', 'flamingo.yaml');

    const valuesArgs = await resolveChartValuesArgs({
      moduleId: this.id,
      chartName: 'flamingo',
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
        'upgrade', '--install', releaseName, chartPath,
        '--version', FLAMINGO_CHART_VERSION,
        '--namespace', targetNamespace,
        '--kube-context', kubeContext,
        ...valuesArgs,
        // FG-4: ingress is opt-in (options.enableIngress === true).
        '--set', `ingress.enabled=${options?.enableIngress === true}`,
        ...(options?.enableIngress === true ? [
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
      onLog(`[flamingo] Successfully deployed Flamingo in namespace '${targetNamespace}'!${options?.enableIngress === true ? ` Ingress: https://${ingressHost}` : ' Ingress disabled (opt-in via options.enableIngress).'}`);
      onLog('[flamingo] WARNING: captured credentials are written to the configured outputs (default stdout = pod logs). Restrict pod-log access or configure a file/webhook output.');
      onLog('[flamingo] Protocol listeners active: SSH (22), HTTP/S (80/443), LDAP/S (389/636), DNS (53), FTP (21), SNMP (161)');
    }
  }

  /**
   * Uninstall Flamingo and optionally delete the namespace.
   */
  async uninstall({ clusterName = 'vigilante-dev', namespace = null, onLog = null, deleteNamespace = false, provider = null, options = {} } = {}) {
    const targetNamespace = namespace || this.namespace;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'flamingo';
    const releaseName = isStandardNs ? 'flamingo' : `${targetNamespace}-flamingo`;
    // AB-14: resolve the named cluster first, fail-closed; uninstall
    // failures propagate (never swallowed as success).
    const resolvedProvider = provider || options?.provider || null;
    const kubeEnv = getKubeExecutionEnv();
    const { ctxArgs, context: kubeContext } = await resolveClusterContext(clusterName, resolvedProvider, kubeEnv);
    const errors = [];
    const steps = { helm: 'pending', namespace: 'skipped' };
    if (onLog) onLog(`[flamingo] Uninstalling from namespace '${targetNamespace}' on cluster '${clusterName}' (context '${kubeContext}')...`);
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
        '-l', 'app.kubernetes.io/name=flamingo', '--ignore-not-found=true'], { env: kubeEnv });
      steps.pvc = 'done';
    } catch (err) {
      steps.pvc = 'failed';
      errors.push(`PVC delete failed: ${err.message}`);
    }
    if (deleteNamespace && targetNamespace !== 'default' && targetNamespace !== 'kube-system') {
      if (steps.helm === 'failed') {
        steps.namespace = 'skipped-helm-failed';
      } else {
        if (onLog) onLog(`[flamingo] Deleting namespace '${targetNamespace}'...`);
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
      const err = new Error(`flamingo uninstall incomplete: ${errors.join('; ')}`);
      err.result = result;
      throw err;
    }
    return result;
  }

  /**
   * Check status of Flamingo components.
   */
  async status({ domain = 'vigilante.local', clusterName = 'vigilante-dev', namespace = null, provider = null, options = {} } = {}) {
    const targetNamespace = namespace || this.namespace;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'flamingo';
    const releaseName = isStandardNs ? 'flamingo' : `${targetNamespace}-flamingo`;
    // CDE-9: resolver context + Helm-release installed-ness; Unknown
    // stays Unknown (installed:null), never Not Installed.
    const result = await getModuleHelmStatus({
      id: this.id,
      name: this.name,
      namespace: targetNamespace,
      releaseName,
      clusterName,
      provider: provider || options?.provider || null,
      labelSelector: 'app.kubernetes.io/name=flamingo',
      endpoints: await this.getEndpoints({ domain, namespace: targetNamespace }).catch(() => [])
    });
    return { ...result,  endpoints: result.installed ? result.endpoints : [] };
  }

  /**
   * List listener endpoints and web ingress for Flamingo.
   */
  async getEndpoints({ domain = 'vigilante.local', namespace = null } = {}) {
    const targetNamespace = namespace || this.namespace;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'flamingo';
    const webUrl = isStandardNs ? `https://flamingo.${domain}` : `https://${targetNamespace}-flamingo.${domain}`;
    const serviceHost = `flamingo.${targetNamespace}.svc.cluster.local`;

    return [
      {
        name: `Flamingo Web / HTTP Ingress (${targetNamespace})`,
        url: webUrl,
        namespace: targetNamespace,
        description: 'Flamingo HTTP/HTTPS credential harvester ingress endpoint'
      },
      {
        name: `Flamingo SSH Listener (Internal, ${targetNamespace})`,
        url: `${serviceHost}:22`,
        namespace: targetNamespace,
        description: 'Internal SSH credential harvester (TCP 22)'
      },
      {
        name: `Flamingo LDAP Listener (Internal, ${targetNamespace})`,
        url: `${serviceHost}:389`,
        namespace: targetNamespace,
        description: 'Internal LDAP/LDAPS credential harvester (TCP 389/636)'
      },
      {
        name: `Flamingo DNS Listener (Internal, ${targetNamespace})`,
        url: `${serviceHost}:53`,
        namespace: targetNamespace,
        description: 'Internal DNS credential & query harvester (UDP/TCP 53)'
      },
      {
        name: `Flamingo FTP Listener (Internal, ${targetNamespace})`,
        url: `${serviceHost}:21`,
        namespace: targetNamespace,
        description: 'Internal FTP credential harvester (TCP 21)'
      },
      {
        name: `Flamingo SNMP Listener (Internal, ${targetNamespace})`,
        url: `${serviceHost}:161`,
        namespace: targetNamespace,
        description: 'Internal SNMP community string harvester (UDP 161)'
      }
    ];
  }
}
