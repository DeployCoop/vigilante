import { execa } from 'execa';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import os from 'node:os';
import { BaseModule } from '../base.js';
import { execStream } from '../../utils/exec.js';
import { applyK8sTlsSecret } from '../../engine/certs.js';
import { ensureNamespace, getClusterContextArgs, getKubeExecutionEnv } from '../../engine/k8s.js';
import { resolveChartValuesArgs } from '../../engine/helm.js';
import { loadConfig, saveConfig } from '../../engine/config.js';
import {
  prepareVigilSocLdapPreHelm,
  finalizeVigilSocLdapPostHelm,
  cleanupVigilSocLdapIntegration
} from '../../engine/vigil-sync.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export const DEFAULT_VIGIL_LOCAL_CHART_PATH = '/opt/vigil/infra/helm/vigil';

export class VigilLocalModule extends BaseModule {
  constructor() {
    super({
      id: 'vigil-local',
      name: 'Vigil AI SOC (Local Source / Dev)',
      description: 'Vigil Autonomous AI-Native SOC Platform installed directly from local checkout',
      category: 'soc',
      version: '0.6.0',
      dependencies: ['opensearch'],
      defaultEnabled: false
    });
    this.namespace = 'vigil-local';
    this.tlsSecretName = 'vigil-local-tls';
  }

  /**
   * Get dynamic module description reflecting current local chart path
   */
  get description() {
    const curPath = this.getChartPath();
    return `Vigil Autonomous AI-Native SOC Platform installed directly from local checkout at ${curPath}`;
  }

  set description(val) {
    this._description = val;
  }

  /**
   * Get configured local Vigil Helm chart path
   * @returns {string}
   */
  getChartPath() {
    const cfg = loadConfig();
    return process.env.VIGIL_LOCAL_CHART_PATH ||
      cfg?.modules?.vigilLocal?.chartPath ||
      cfg?.vigilLocalChartPath ||
      DEFAULT_VIGIL_LOCAL_CHART_PATH;
  }

  /**
   * Update configured local Vigil Helm chart path in config.yaml
   * @param {string} newPath
   * @returns {Promise<{ path: string, exists: boolean }>}
   */
  async setChartPath(newPath) {
    if (!newPath || typeof newPath !== 'string') {
      throw new Error('Chart path must be a non-empty string');
    }
    const cleanInput = newPath.trim();
    const expanded = cleanInput.startsWith('~') ? path.join(os.homedir(), cleanInput.slice(1)) : cleanInput;
    const resolved = path.resolve(expanded);

    const cfg = loadConfig();
    cfg.modules = cfg.modules || {};
    cfg.modules.vigilLocal = cfg.modules.vigilLocal || {};
    cfg.modules.vigilLocal.chartPath = resolved;
    cfg.vigilLocalChartPath = resolved;
    await saveConfig(cfg);

    let exists = false;
    try {
      await fs.access(path.join(resolved, 'Chart.yaml'));
      exists = true;
    } catch {
      exists = false;
    }

    return { path: resolved, exists };
  }

  /**
   * Resolve and validate the path to the local Vigil Helm chart
   * @param {Object} [options]
   * @returns {Promise<string>}
   */
  async resolveLocalChartPath(options = {}) {
    const candidatePath = options?.chartPath || this.getChartPath();
    const expanded = candidatePath.startsWith('~') ? path.join(os.homedir(), candidatePath.slice(1)) : candidatePath;
    const resolved = path.resolve(expanded);
    const chartYaml = path.join(resolved, 'Chart.yaml');

    try {
      await fs.access(chartYaml);
      return resolved;
    } catch (err) {
      throw new Error(
        `Local Vigil Helm chart not found at '${resolved}'. ` +
        `Please ensure the repository is checked out or configure 'vigilLocalChartPath' in config.yaml.`
      );
    }
  }

  /**
   * Read the chart version from a local checkout's Chart.yaml.
   * Fails closed when the version cannot be determined — installing
   * without a pinned version is exactly the R44 gap.
   * @param {string} chartPath - Resolved local chart directory
   * @returns {Promise<string>} The chart version (e.g. '1.2.0')
   */
  async readLocalChartVersion(chartPath) {
    const chartYaml = await fs.readFile(path.join(chartPath, 'Chart.yaml'), 'utf8');
    const match = chartYaml.match(/^version:\s*['"]?([^'"\s#]+)/m);
    if (!match) {
      throw new Error(
        `Local Vigil Helm chart at '${chartPath}' has no version in Chart.yaml; refusing to install unpinned.`
      );
    }
    return match[1];
  }

  /**
   * Install Vigil AI SOC Platform from local checkout into target namespace
   */
  async install({
    domain = 'vigilante.local',
    certPath,
    keyPath,
    clusterName = 'vigilante-dev',
    namespace = null,
    onLog = null,
    options = {}
  }) {
    const targetNamespace = namespace || options?.namespace || this.namespace;
    const targetTlsSecret = `${targetNamespace}-tls`;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'vigil-local';
    const releaseName = isStandardNs ? 'vigil-local' : `${targetNamespace}-vigil-local`;
    const ingressHost = isStandardNs ? `vigil-local.${domain}` : `${targetNamespace}-vigil-local.${domain}`;

    // 1. Resolve local chart path
    const vigilChartPath = await this.resolveLocalChartPath(options);
    // R44: pin the chart version. The chart comes from a local checkout,
    // so its version is read from that checkout's Chart.yaml at install
    // time rather than hardcoded — the module must not guess the
    // checkout's version.
    const vigilChartVersion = await this.readLocalChartVersion(vigilChartPath);
    if (onLog) {
      onLog(`[vigil-local] Resolved local Vigil Helm chart: ${vigilChartPath} (chart version ${vigilChartVersion})`);
      onLog(`[vigil-local] Preparing namespace '${targetNamespace}' on cluster '${clusterName}'...`);
    }

    // 1b. Build local vigil-backend image and import into k3d
    const repoRoot = path.resolve(vigilChartPath, '../../..');
    const backendDockerfile = path.join(repoRoot, 'infra', 'docker', 'Dockerfile.backend');
    if (fsSync.existsSync(backendDockerfile)) {
      let imageTag = '1.1.2';
      const versionFile = path.join(repoRoot, 'VERSION');
      if (fsSync.existsSync(versionFile)) {
        imageTag = fsSync.readFileSync(versionFile, 'utf8').trim() || imageTag;
      }
      const imageRef = `ghcr.io/vigil-soc/vigil-backend:${imageTag}`;
      if (onLog) onLog(`[vigil-local] Building local image '${imageRef}' from ${backendDockerfile}...`);
      await execStream('docker', ['build', '-f', backendDockerfile, '-t', imageRef, repoRoot], { onLog });
      if (options?.provider !== 'k3s') {
        try {
          if (onLog) onLog(`[vigil-local] Importing '${imageRef}' into k3d cluster '${clusterName}'...`);
          await execa('k3d', ['image', 'import', imageRef, '-c', clusterName]);
        } catch (err) {
          if (onLog) onLog(`[vigil-local] Warning: k3d image import failed (${err.message})`);
        }
      }
    }

    // 2. Ensure namespace exists safely
    await ensureNamespace(targetNamespace, { onLog });

    // 3. Inject mkcert TLS secret for Ingress into target namespace
    if (certPath && keyPath) {
      if (onLog) onLog(`[vigil-local] Injecting mkcert TLS secret '${targetTlsSecret}' into namespace '${targetNamespace}'...`);
      await applyK8sTlsSecret({
        namespace: targetNamespace,
        secretName: targetTlsSecret,
        certPath,
        keyPath
      });
    }

    // 4. Resolve default and custom Helm values
    if (onLog) onLog(`[vigil-local] Deploying local Vigil AI SOC '${releaseName}' (Ingress: https://${ingressHost})...`);
    const defaultValuesPath = path.join(__dirname, 'values', 'vigil.yaml');
    const vigilValuesArgs = await resolveChartValuesArgs({
      moduleId: this.id,
      chartName: 'vigil',
      defaultValuesPath,
      customValuesPath: options?.customValuesPath || options?.values,
      customValuesDir: options?.customValuesDir || options?.valuesDir,
      domain,
      tlsSecretName: targetTlsSecret,
      namespace: targetNamespace,
      clusterName,
      onLog
    });

    let ldapPrep = { enabled: false, helmValuesFile: null, cleanup: async () => {} };
    if (!options?.skipLdapSync) {
      ldapPrep = await prepareVigilSocLdapPreHelm({
        namespace: targetNamespace,
        releaseName,
        ingressHost,
        tlsSecretName: targetTlsSecret,
        certPath,
        clusterName,
        provider: options?.provider || null,
        onLog
      });
    }

    // 5. Execute Helm install / upgrade from local chart directory
    try {
      const vigilArgs = [
        'upgrade', '--install', releaseName, vigilChartPath,
        '--namespace', targetNamespace,
        '--timeout', options?.timeout || '10m',
        ...vigilValuesArgs,
        ...(ldapPrep.enabled && ldapPrep.helmValuesFile ? ['-f', ldapPrep.helmValuesFile] : [])
      ];
      await execStream('helm', vigilArgs, { onLog });

      if (onLog) onLog(`[vigil-local] Successfully deployed Vigil AI SOC (Local) in namespace '${targetNamespace}'! Ingress: https://${ingressHost}`);

      if (ldapPrep.enabled) {
        try {
          await finalizeVigilSocLdapPostHelm({
            namespace: targetNamespace,
            releaseName,
            ingressHost,
            domain,
            clusterName,
            provider: options?.provider || null,
            ldapCfg: ldapPrep.ldapCfg,
            podLdapTarget: ldapPrep.podLdapTarget,
            onLog
          });
        } catch (ldapErr) {
          if (options?.strictLdapSync) {
            throw ldapErr;
          }
          if (onLog) {
            onLog(`[vigil-local] Warning: Vigil OpenLDAP/SCIM sync failed (${ldapErr.message}); Helm release remains healthy.`);
          }
        }
      }
    } finally {
      await ldapPrep.cleanup();
    }
  }

  /**
   * Uninstall vigil-local and optionally delete its namespace
   */
  async uninstall({ clusterName = 'vigilante-dev', namespace = null, onLog = null, deleteNamespace = false, options = {} } = {}) {
    const targetNamespace = namespace || this.namespace;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'vigil-local';
    const releaseName = isStandardNs ? 'vigil-local' : `${targetNamespace}-vigil-local`;

    if (onLog) onLog(`[vigil-local] Uninstalling Vigil AI SOC (Local) from namespace '${targetNamespace}'...`);
    try {
      await cleanupVigilSocLdapIntegration({
        namespace: targetNamespace,
        clusterName,
        provider: options?.provider || null,
        onLog
      });
    } catch {
      // Ignore LDAP integration cleanup errors during uninstall
    }
    try {
      await execa('helm', ['uninstall', releaseName, '-n', targetNamespace]);
    } catch {
      // Ignore if not present
    }

    if (deleteNamespace && targetNamespace !== 'default' && targetNamespace !== 'kube-system') {
      if (onLog) onLog(`[vigil-local] Deleting namespace '${targetNamespace}'...`);
      try {
        await execa('kubectl', ['delete', 'namespace', targetNamespace, '--timeout=60s']);
      } catch {
        // Ignore if already deleted
      }
    }
  }

  /**
   * Check status of vigil-local components in target namespace
   */
  async status({ domain = 'vigilante.local', clusterName = 'vigilante-dev', namespace = null, options = {} } = {}) {
    const targetNamespace = namespace || this.namespace;

    try {
      const kubeEnv = getKubeExecutionEnv();
      const ctxArgs = await getClusterContextArgs(clusterName, options?.provider || null);
      const { stdout: podsJson } = await execa('kubectl', [
        'get', 'pods',
        '-n', targetNamespace,
        ...ctxArgs,
        '--request-timeout=3s',
        '-o', 'json'
      ], { env: kubeEnv });
      const parsed = JSON.parse(podsJson);
      const pods = (parsed.items || []).map(p => ({
        name: p.metadata.name,
        namespace: p.metadata.namespace || targetNamespace,
        phase: p.status.phase,
        ready: p.status.containerStatuses?.every(c => c.ready) || false,
        restarts: p.status.containerStatuses?.reduce((acc, c) => acc + c.restartCount, 0) || 0
      }));

      const isInstalled = pods.length > 0;
      const allReady = isInstalled && pods.every(p => p.ready || p.phase === 'Succeeded');

      return {
        id: this.id,
        name: this.name,
        namespace: targetNamespace,
        installed: isInstalled,
        status: allReady ? 'Ready' : isInstalled ? 'Deploying / Degraded' : 'Not Installed',
        pods,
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
        endpoints: []
      };
    }
  }

  /**
   * List endpoints for vigil-local in target namespace
   */
  async getEndpoints({ domain = 'vigilante.local', namespace = null } = {}) {
    const targetNamespace = namespace || this.namespace;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'vigil-local';
    const webUrl = isStandardNs ? `https://vigil-local.${domain}` : `https://${targetNamespace}-vigil-local.${domain}`;

    return [
      {
        name: `Vigil AI SOC Platform (Local, ${targetNamespace})`,
        url: webUrl,
        namespace: targetNamespace,
        description: 'Vigil autonomous AI SOC investigation platform running from local repository checkout'
      },
      {
        name: `Vigil Backend API (Local, ${targetNamespace})`,
        url: `http://vigil-backend.${targetNamespace}.svc.cluster.local:6987`,
        namespace: targetNamespace,
        description: 'Vigil REST API & real-time investigation endpoints'
      }
    ];
  }

  /**
   * Run network threat simulation against OpenSearch SIEM in target namespace
   */
  async simulateThreats({ clusterName = 'vigilante-dev', namespace = null, onLog = null } = {}) {
    const targetNamespace = namespace || this.namespace;
    const { globalModuleRegistry } = await import('../registry.js');
    const osModule = globalModuleRegistry.get('opensearch');
    if (osModule && typeof osModule.simulateThreats === 'function') {
      return osModule.simulateThreats({ clusterName, namespace: targetNamespace, onLog });
    }
    throw new Error('OpenSearch module is required to simulate and ingest threat events.');
  }
}
