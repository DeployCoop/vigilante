import { execa } from 'execa';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import os from 'node:os';
import { BaseModule } from '../base.js';
import { execStream } from '../../utils/exec.js';
import { applyK8sTlsSecret } from '../../engine/certs.js';
import { ensureNamespace, getClusterContextArgs, getKubeExecutionEnv, resolveClusterContext, getModuleHelmStatus } from '../../engine/k8s.js';
import { resolveChartValuesArgs } from '../../engine/helm.js';
import { loadConfig, saveConfig, getVigilanteConfigDir } from '../../engine/config.js';
import crypto from 'node:crypto';
import {
  prepareVigilSocLdapPreHelm,
  finalizeVigilSocLdapPostHelm,
  cleanupVigilSocLdapIntegration
} from '../../engine/vigil-sync.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export const DEFAULT_VIGIL_LOCAL_CHART_PATH = '/opt/vigil/infra/helm/vigil';

// FG-9: vigil-local secrets are generated once, persisted 0600, and
// reused; shipped values carry empty defaults and DEV_MODE=false.
async function resolveVigilLocalSecret(name, provided = null) {
  if (provided) return provided;
  const file = path.join(getVigilanteConfigDir(), 'vigil-local', name);
  try {
    const stat = await fs.lstat(file);
    if (stat.isSymbolicLink() || !stat.isFile()) throw new Error(`Refusing secret file '${file}': not a regular file`);
    const existing = (await fs.readFile(file, 'utf8')).trim();
    if (existing) { await fs.chmod(file, 0o600).catch(() => {}); return existing; }
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }
  const value = crypto.randomBytes(32).toString('base64url');
  await fs.mkdir(path.dirname(file), { recursive: true, mode: 0o700 });
  await fs.writeFile(file, `${value}\n`, { mode: 0o600, flag: 'wx' });
  return value;
}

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
    provider = null,
    options = {}
  }) {
    const targetNamespace = namespace || options?.namespace || this.namespace;
    const targetTlsSecret = `${targetNamespace}-tls`;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'vigil-local';
    const releaseName = isStandardNs ? 'vigil-local' : `${targetNamespace}-vigil-local`;
    const ingressHost = isStandardNs ? `vigil-local.${domain}` : `${targetNamespace}-vigil-local.${domain}`;
    // AB-14/FG-1/NEW-3: resolve the named cluster ONCE, fail-closed;
    // thread ctxArgs+kubeEnv through namespace/TLS/helm. Provider
    // may arrive top-level or in options (AB-15).
    const resolvedProvider = provider || options?.provider || null;
    const kubeEnv = getKubeExecutionEnv();
    const { ctxArgs, context: kubeContext } = await resolveClusterContext(clusterName, resolvedProvider, kubeEnv);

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
      if (kubeContext.startsWith('k3d-')) {
        try {
          if (onLog) onLog(`[vigil-local] Importing '${imageRef}' into k3d cluster '${clusterName}'...`);
          await execa('k3d', ['image', 'import', imageRef, '-c', clusterName]);
        } catch (err) {
          if (onLog) onLog(`[vigil-local] Warning: k3d image import failed (${err.message})`);
        }
      }
    }

    // 2. Ensure namespace exists safely
    await ensureNamespace(targetNamespace, { onLog, clusterName, provider: resolvedProvider, ctxArgs, kubeEnv, requireContext: true });

    // 3. Inject mkcert TLS secret for Ingress into target namespace
    if (certPath && keyPath) {
      if (onLog) onLog(`[vigil-local] Injecting mkcert TLS secret '${targetTlsSecret}' into namespace '${targetNamespace}'...`);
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
    try {
      let ldapPrep = { enabled: false, helmValuesFile: null, cleanup: async () => {} };
      if (!options?.skipLdapSync) {
        ldapPrep = await prepareVigilSocLdapPreHelm({
          namespace: targetNamespace,
          releaseName,
          ingressHost,
          tlsSecretName: targetTlsSecret,
          certPath,
          clusterName,
          provider: resolvedProvider,
          onLog
        });
      }

      // 5. Execute Helm install / upgrade from local chart directory
      try {
        const vigilArgs = [
          'upgrade', '--install', releaseName, vigilChartPath,
          '--namespace', targetNamespace,
        '--kube-context', kubeContext,
          '--timeout', options?.timeout || '10m',
          ...vigilValuesArgs,
          ...(ldapPrep.enabled && ldapPrep.helmValuesFile ? ['-f', ldapPrep.helmValuesFile] : [])
        ];
        await execStream('helm', vigilArgs, { onLog, env: kubeEnv });

        if (onLog) onLog(`[vigil-local] Successfully deployed Vigil AI SOC (Local) in namespace '${targetNamespace}'! Ingress: https://${ingressHost}`);

        if (ldapPrep.enabled) {
          try {
            await finalizeVigilSocLdapPostHelm({
              namespace: targetNamespace,
              releaseName,
              ingressHost,
              domain,
              clusterName,
              provider: resolvedProvider,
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
    } finally {
      await vigilValuesArgs.cleanup();
    }
  }

  /**
   * Uninstall vigil-local and optionally delete its namespace
   */
  async uninstall({ clusterName = 'vigilante-dev', namespace = null, onLog = null, deleteNamespace = false, provider = null, options = {} } = {}) {
    const targetNamespace = namespace || this.namespace;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'vigil-local';
    const releaseName = isStandardNs ? 'vigil-local' : `${targetNamespace}-vigil-local`;
    // AB-14: resolve the named cluster first, fail-closed; uninstall
    // failures propagate (never swallowed as success).
    const resolvedProvider = provider || options?.provider || null;
    const kubeEnv = getKubeExecutionEnv();
    const { ctxArgs, context: kubeContext } = await resolveClusterContext(clusterName, resolvedProvider, kubeEnv);
    const errors = [];
    const steps = { helm: 'pending', namespace: 'skipped' };
    if (onLog) onLog(`[vigil-local] Uninstalling from namespace '${targetNamespace}' on cluster '${clusterName}' (context '${kubeContext}')...`);

    try {
      const cleanup = await cleanupVigilSocLdapIntegration({
        namespace: targetNamespace, clusterName, provider: resolvedProvider, onLog
      });
      steps.ldapCleanup = cleanup?.ok === false ? 'partial' : 'done';
      if (cleanup?.ok === false) errors.push(`LDAP cleanup partial: ${(cleanup.failures || []).join('; ') || 'see log'}`);
    } catch (err) {
      steps.ldapCleanup = 'failed';
      errors.push(`LDAP cleanup failed: ${err.message}`);
    }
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
        if (onLog) onLog(`[vigil-local] Deleting namespace '${targetNamespace}'...`);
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
      const err = new Error(`vigil-local uninstall incomplete: ${errors.join('; ')}`);
      err.result = result;
      throw err;
    }
    return result;
  }

  /**
   * Check status of vigil-local components in target namespace
   */
  async status({ domain = 'vigilante.local', clusterName = 'vigilante-dev', namespace = null, provider = null, options = {} } = {}) {
    const targetNamespace = namespace || this.namespace;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'vigil-local';
    const releaseName = isStandardNs ? 'vigil-local' : `${targetNamespace}-vigil-local`;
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
