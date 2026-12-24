import { execa } from 'execa';
import crypto from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import fs from 'node:fs/promises';
import { BaseModule } from '../base.js';
import { execStream } from '../../utils/exec.js';
import { applyK8sTlsSecret } from '../../engine/certs.js';
import { ensureNamespace } from '../../engine/k8s.js';
import { resolveChartValuesArgs } from '../../engine/helm.js';
import { getVigilanteConfigDir } from '../../engine/config.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// R44: pin the upstream chart versions (verified against the
// opensearch Helm repo 2026-12-03).
export const OPENSEARCH_CHART_VERSION = '3.11.0';
export const OPENSEARCH_DASHBOARDS_CHART_VERSION = '3.10.0';

// R04: the admin password is generated once at install, persisted 0600
// under the vigilante config dir, and reused on reinstall so upgrades
// do not lock the operator out. It is never printed or logged.
export const OPENSEARCH_ADMIN_PASSWORD_FILE = 'opensearch/admin-password';

export function getOpenSearchAdminPasswordFile() {
  return path.join(getVigilanteConfigDir(), OPENSEARCH_ADMIN_PASSWORD_FILE);
}

export async function resolveOpenSearchAdminPassword() {
  const passwordFile = getOpenSearchAdminPasswordFile();
  try {
    const existing = (await fs.readFile(passwordFile, 'utf8')).trim();
    if (existing) return existing;
  } catch {
    // No stored password yet — generate one below.
  }
  // OpenSearch requires a strong admin password (upper + lower + digit +
  // special, min 8 chars). Base64url covers the first three classes
  // almost surely, but not surely — force one of each class in.
  const chars = crypto.randomBytes(24).toString('base64url').split('');
  chars[0] = 'A';
  chars[1] = 'a';
  chars[2] = '0';
  chars[3] = '!';
  const password = chars.join('');
  await fs.mkdir(path.dirname(passwordFile), { recursive: true, mode: 0o700 });
  await fs.writeFile(passwordFile, `${password}\n`, { mode: 0o600 });
  return password;
}

export class OpenSearchModule extends BaseModule {
  constructor() {
    super({
      id: 'opensearch',
      name: 'OpenSearch SIEM',
      description: 'OpenSearch Analytics Cluster, Security Dashboards & Threat Ingestion Pipeline',
      category: 'siem',
      version: '1.0.0',
      dependencies: [],
      defaultEnabled: true
    });
  }

  /**
   * Install OpenSearch SIEM & Security Dashboards into target namespace
   */
  async install({
    domain = 'vigilante.local',
    certPath = null,
    keyPath = null,
    clusterName = 'vigilante-dev',
    namespace = 'default',
    onLog = null,
    options = {}
  }) {
    const targetNamespace = namespace || options?.namespace || this.namespace;
    const targetTlsSecret = `${targetNamespace}-tls`;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'opensearch';
    const osRelease = isStandardNs ? 'opensearch' : `${targetNamespace}-opensearch`;
    const dashboardsRelease = isStandardNs ? 'opensearch-dashboards' : `${targetNamespace}-opensearch-dashboards`;

    if (onLog) onLog(`[opensearch] Preparing namespace '${targetNamespace}' on cluster '${clusterName}'...`);

    // 1. Ensure namespace exists safely
    await ensureNamespace(targetNamespace, { onLog });

    // 2. Inject mkcert TLS secret for Ingress into target namespace
    if (certPath && keyPath) {
      if (onLog) onLog(`[opensearch] Injecting mkcert TLS secret '${targetTlsSecret}' into namespace '${targetNamespace}'...`);
      await applyK8sTlsSecret({
        namespace: targetNamespace,
        secretName: targetTlsSecret,
        certPath,
        keyPath
      });
    }

    // 3. Add and update OpenSearch Helm repository
    if (onLog) onLog('[opensearch] Configuring OpenSearch Helm repository...');
    await execa('helm', ['repo', 'add', 'opensearch', 'https://opensearch-project.github.io/helm-charts/']);
    await execa('helm', ['repo', 'update', 'opensearch']);

    // 4. Install OpenSearch Single-Node Dev Cluster
    if (onLog) onLog(`[opensearch] Deploying OpenSearch cluster '${osRelease}' in namespace '${targetNamespace}'...`);
    const osDefaultValues = path.join(__dirname, 'values', 'opensearch.yaml');
    const osValuesArgs = await resolveChartValuesArgs({
      moduleId: this.id,
      chartName: 'opensearch',
      defaultValuesPath: osDefaultValues,
      customValuesPath: options?.customValuesPath || options?.values,
      customValuesDir: options?.customValuesDir || options?.valuesDir,
      domain,
      tlsSecretName: targetTlsSecret,
      namespace: targetNamespace,
      clusterName,
      onLog
    });
    try {
      const osArgs = [
        'upgrade', '--install', '--wait', osRelease, 'opensearch/opensearch',
        '--version', OPENSEARCH_CHART_VERSION,
        '--namespace', targetNamespace,
        '--timeout', options?.timeout || '10m',
        ...osValuesArgs
      ];
      // R04: pass the generated admin password via a generated override
      // values file (-f AFTER the module values, so it wins). Helm replaces
      // whole lists on -f merge, so the override carries the COMPLETE
      // extraEnvs list — the module values file's entries plus the password.
      // The override is removed after install; the password itself lives in
      // the persisted password file.
      const adminPassword = await resolveOpenSearchAdminPassword();
      const adminOverrideDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-opensearch-admin-'));
      const adminOverridePath = path.join(adminOverrideDir, 'admin-password.yaml');
      await fs.writeFile(adminOverridePath, [
        '# Generated by vigilante at install time. Holds the random OpenSearch admin',
        '# password — do not commit, do not print. Removed after install.',
        'extraEnvs:',
        '  - name: DISABLE_SECURITY_PLUGIN',
        '    value: "false"',
        '  - name: DISABLE_INSTALL_DEMO_CONFIG',
        '    value: "false"',
        '  - name: OPENSEARCH_INITIAL_ADMIN_PASSWORD',
        `    value: "${adminPassword}"`,
        ''
      ].join('\n'), { mode: 0o600 });
      osArgs.push('-f', adminOverridePath);
      try {
        await execStream('helm', osArgs, { onLog });
      } finally {
        await fs.rm(adminOverrideDir, { recursive: true, force: true });
      }
    } finally {
      await osValuesArgs.cleanup();
    }
    if (onLog) {
      onLog(`[opensearch] Admin password generated and stored at ${getOpenSearchAdminPasswordFile()} (0600); it is not printed. Log in to the dashboard as admin with that password.`);
    }

    // 5. Install OpenSearch Dashboards with Ingress and TLS
    const dashboardHost = isStandardNs ? `siem.${domain}` : `${targetNamespace}-siem.${domain}`;
    if (onLog) onLog(`[opensearch] Deploying Dashboards '${dashboardsRelease}' (Ingress: https://${dashboardHost})...`);
    const dashboardsDefaultValues = path.join(__dirname, 'values', 'opensearch-dashboards.yaml');
    const dashboardsValuesArgs = await resolveChartValuesArgs({
      moduleId: this.id,
      chartName: 'opensearch-dashboards',
      defaultValuesPath: dashboardsDefaultValues,
      customValuesPath: options?.customValuesPath || options?.values,
      customValuesDir: options?.customValuesDir || options?.valuesDir,
      domain,
      tlsSecretName: targetTlsSecret,
      namespace: targetNamespace,
      clusterName,
      onLog
    });
    try {
      const dashboardsArgs = [
        'upgrade', '--install', '--wait', dashboardsRelease, 'opensearch/opensearch-dashboards',
        '--version', OPENSEARCH_DASHBOARDS_CHART_VERSION,
        '--namespace', targetNamespace,
        '--timeout', options?.timeout || '10m',
        ...dashboardsValuesArgs
      ];
      await execStream('helm', dashboardsArgs, { onLog });
    } finally {
      await dashboardsValuesArgs.cleanup();
    }

    // 6. Apply Network Threat Detection Rules Manifest
    const rulesManifestPath = path.join(__dirname, 'manifests', 'network-threat-pipeline.yaml');
    try {
      await fs.access(rulesManifestPath);
      if (onLog) onLog(`[opensearch] Applying SIGMA network threat detection rules ConfigMap to '${targetNamespace}'...`);
      await execa('kubectl', ['apply', '-f', rulesManifestPath, '-n', targetNamespace]);
    } catch {
      // Manifest application error is non-fatal
    }

    if (onLog) onLog(`[opensearch] Successfully deployed OpenSearch SIEM in namespace '${targetNamespace}'! Ingress: https://${dashboardHost}`);
  }

  /**
   * Uninstall OpenSearch and optionally delete its namespace
   */
  async uninstall({ clusterName = 'vigilante-dev', namespace = null, onLog = null, deleteNamespace = false } = {}) {
    const targetNamespace = namespace || this.namespace;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'opensearch';
    const osRelease = isStandardNs ? 'opensearch' : `${targetNamespace}-opensearch`;
    const dashboardsRelease = isStandardNs ? 'opensearch-dashboards' : `${targetNamespace}-opensearch-dashboards`;

    if (onLog) onLog(`[opensearch] Uninstalling OpenSearch Dashboards from namespace '${targetNamespace}'...`);
    try {
      await execa('helm', ['uninstall', dashboardsRelease, '-n', targetNamespace]);
    } catch {
      // Ignore if not present
    }

    if (onLog) onLog(`[opensearch] Uninstalling OpenSearch core cluster from namespace '${targetNamespace}'...`);
    try {
      await execa('helm', ['uninstall', osRelease, '-n', targetNamespace]);
    } catch {
      // Ignore if not present
    }

    if (deleteNamespace && targetNamespace !== 'default' && targetNamespace !== 'kube-system') {
      if (onLog) onLog(`[opensearch] Deleting namespace '${targetNamespace}'...`);
      try {
        await execa('kubectl', ['delete', 'namespace', targetNamespace, '--timeout=60s']);
      } catch {
        // Ignore if already deleted
      }
    }
  }

  /**
   * Check status of OpenSearch components in target namespace
   */
  async status({ domain = 'vigilante.local', clusterName = 'vigilante-dev', namespace = null } = {}) {
    const targetNamespace = namespace || this.namespace;

    try {
      const { stdout: podsJson } = await execa('kubectl', [
        'get', 'pods',
        '-n', targetNamespace,
        '--context', `k3d-${clusterName}`,
        '--request-timeout=3s',
        '-o', 'json'
      ]);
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
   * List endpoints for OpenSearch in target namespace
   */
  async getEndpoints({ domain = 'vigilante.local', namespace = null } = {}) {
    const targetNamespace = namespace || this.namespace;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'opensearch';
    const webUrl = isStandardNs ? `https://siem.${domain}` : `https://${targetNamespace}-siem.${domain}`;

    return [
      {
        name: `OpenSearch SIEM Dashboard (${targetNamespace})`,
        url: webUrl,
        namespace: targetNamespace,
        description: 'Web console for security event monitoring, MITRE threat mapping & dashboards'
      },
      {
        name: `OpenSearch REST API (Internal, ${targetNamespace})`,
        url: `https://opensearch-cluster-master.${targetNamespace}.svc.cluster.local:9200`,
        namespace: targetNamespace,
        description: 'SIEM indices and ECS threat event ingestion API'
      }
    ];
  }

  /**
   * Run the network threat simulator with modular playbooks
   */
  async simulateThreats({
    clusterName = 'vigilante-dev',
    namespace = null,
    scenarioId = null,
    playbook = null,
    customDir = null,
    onLog = null
  } = {}) {
    const targetNamespace = namespace || this.namespace;
    const { executeThreatPlaybook } = await import('../../engine/threats.js');

    const targetPlaybook = playbook || scenarioId || 'recon-sweep';
    return executeThreatPlaybook({
      playbook: targetPlaybook,
      namespace: targetNamespace,
      clusterName,
      customDir,
      onLog
    });
  }
}
