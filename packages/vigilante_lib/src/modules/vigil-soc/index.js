import { execa } from 'execa';
import crypto from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import fs from 'node:fs/promises';
import { BaseModule } from '../base.js';
import { execStream } from '../../utils/exec.js';
import { applyK8sTlsSecret } from '../../engine/certs.js';
import { ensureNamespace, getClusterContextArgs, getKubeExecutionEnv } from '../../engine/k8s.js';
import { resolveChartValuesArgs } from '../../engine/helm.js';
import {
  prepareVigilSocLdapPreHelm,
  finalizeVigilSocLdapPostHelm,
  cleanupVigilSocLdapIntegration
} from '../../engine/vigil-sync.js';
import { getVigilanteConfigDir } from '../../engine/config.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// R44: pin the vendored chart version (Chart.yaml version: 1.2.0 —
// tracks upstream Vigil 1.2.0; differs from the module version 1.0.0,
// which is the vigilante wrapper's own version).
export const VIGIL_CHART_VERSION = '1.2.0';

// The Vigil Postgres password is generated once at install, persisted
// 0600 under the vigilante config dir, and reused on reinstall so upgrades
// do not lock the operator out (the Postgres data is keyed to it). It is
// never printed or logged. It is a plain string consumed as the
// POSTGRES_PASSWORD env var — no hash coupling — so a random value works.
export const VIGIL_POSTGRES_PASSWORD_FILE = 'vigil-soc/postgres-password';

export function getVigilPostgresPasswordFile() {
  return path.join(getVigilanteConfigDir(), VIGIL_POSTGRES_PASSWORD_FILE);
}

async function resolveVigilPostgresPassword(passwordFile) {
  try {
    const existing = (await fs.readFile(passwordFile, 'utf8')).trim();
    if (existing) return existing;
  } catch {
    // No stored password yet — generate one below.
  }
  const password = crypto.randomBytes(24).toString('base64url');
  await fs.mkdir(path.dirname(passwordFile), { recursive: true, mode: 0o700 });
  await fs.writeFile(passwordFile, `${password}\n`, { mode: 0o600 });
  return password;
}

export async function resolveVigilSocPostgresPassword() {
  return resolveVigilPostgresPassword(getVigilPostgresPasswordFile());
}

export class VigilSOCModule extends BaseModule {
  constructor() {
    super({
      id: 'vigil-soc',
      name: 'Vigil AI SOC',
      description: 'Vigil Autonomous AI-Native Security Operations Center Platform',
      category: 'soc',
      version: '1.0.0',
      dependencies: ['opensearch'],
      defaultEnabled: true
    });
    this.namespace = 'vigil-soc';
    this.tlsSecretName = 'vigil-soc-tls';
  }

  /**
   * Install Vigil AI SOC Platform into target namespace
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
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'vigil-soc';
    const releaseName = isStandardNs ? 'vigil' : `${targetNamespace}-vigil`;
    const ingressHost = isStandardNs ? `vigil.${domain}` : `${targetNamespace}-vigil.${domain}`;

    if (onLog) onLog(`[vigil-soc] Preparing namespace '${targetNamespace}' on cluster '${clusterName}'...`);

    // 1. Ensure namespace exists safely
    await ensureNamespace(targetNamespace, { onLog });

    // 2. Inject mkcert TLS secret for Ingress into target namespace
    if (certPath && keyPath) {
      if (onLog) onLog(`[vigil-soc] Injecting mkcert TLS secret '${targetTlsSecret}' into namespace '${targetNamespace}'...`);
      await applyK8sTlsSecret({
        namespace: targetNamespace,
        secretName: targetTlsSecret,
        certPath,
        keyPath
      });
    }

    // 3. Install Vigil AI-Native SOC Platform (Backend, Daemon, LLM Worker, Agent Worker, Postgres, Redis)
    if (onLog) onLog(`[vigil-soc] Deploying Vigil AI SOC '${releaseName}' (Ingress: https://${ingressHost})...`);
    const vigilChartPath = path.join(__dirname, 'charts', 'vigil');
    const vigilDefaultValues = path.join(__dirname, 'values', 'vigil.yaml');
    const vigilValuesArgs = await resolveChartValuesArgs({
      moduleId: this.id,
      chartName: 'vigil',
      defaultValuesPath: vigilDefaultValues,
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

    // The Postgres password travels via a generated override values file
    // (-f AFTER the module values, so it wins) — never --set, whose
    // values are visible in `ps` and land in the exec log. The override
    // is removed after install; the password itself lives in the
    // persisted 0600 file.
    const postgresPassword = await resolveVigilSocPostgresPassword();
    const passwordsOverrideDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-vigil-soc-passwords-'));
    const passwordsOverridePath = path.join(passwordsOverrideDir, 'passwords.yaml');
    await fs.writeFile(passwordsOverridePath, [
      '# Generated by vigilante at install time. Holds the random Vigil',
      '# Postgres password — do not commit, do not print. Removed after install.',
      'secrets:',
      `  postgresPassword: ${JSON.stringify(postgresPassword)}`,
      ''
    ].join('\n'), { mode: 0o600 });

    try {
      const vigilArgs = [
        'upgrade', '--install', releaseName, vigilChartPath,
        '--version', VIGIL_CHART_VERSION,
        '--namespace', targetNamespace,
        '--timeout', options?.timeout || '10m',
        ...vigilValuesArgs,
        '--values', passwordsOverridePath,
        ...(ldapPrep.enabled && ldapPrep.helmValuesFile ? ['-f', ldapPrep.helmValuesFile] : [])
      ];
      await execStream('helm', vigilArgs, { onLog });

      if (onLog) {
        onLog(`[vigil-soc] Successfully deployed Vigil AI SOC in namespace '${targetNamespace}'! Ingress: https://${ingressHost}`);
        onLog(`[vigil-soc] Postgres password generated and stored 0600 at ${getVigilPostgresPasswordFile()}; it is not printed.`);
      }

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
            onLog(`[vigil-soc] Warning: Vigil OpenLDAP/SCIM sync failed (${ldapErr.message}); Helm release remains healthy.`);
          }
        }
      }
    } finally {
      await fs.rm(passwordsOverrideDir, { recursive: true, force: true });
      await ldapPrep.cleanup();
    }
  }

  /**
   * Uninstall vigil-soc and optionally delete its namespace
   */
  async uninstall({ clusterName = 'vigilante-dev', namespace = null, onLog = null, deleteNamespace = false, options = {} } = {}) {
    const targetNamespace = namespace || this.namespace;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'vigil-soc';
    const releaseName = isStandardNs ? 'vigil' : `${targetNamespace}-vigil`;

    if (onLog) onLog(`[vigil-soc] Uninstalling Vigil AI SOC from namespace '${targetNamespace}'...`);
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
      if (onLog) onLog(`[vigil-soc] Deleting namespace '${targetNamespace}'...`);
      try {
        await execa('kubectl', ['delete', 'namespace', targetNamespace, '--timeout=60s']);
      } catch {
        // Ignore if already deleted
      }
    }
  }

  /**
   * Check status of vigil-soc components in target namespace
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
   * List endpoints for vigil-soc in target namespace
   */
  async getEndpoints({ domain = 'vigilante.local', namespace = null } = {}) {
    const targetNamespace = namespace || this.namespace;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'vigil-soc';
    const webUrl = isStandardNs ? `https://vigil.${domain}` : `https://${targetNamespace}-vigil.${domain}`;

    return [
      {
        name: `Vigil AI SOC Platform (${targetNamespace})`,
        url: webUrl,
        namespace: targetNamespace,
        description: 'Vigil autonomous AI SOC investigation & case management platform'
      },
      {
        name: `Vigil Backend API (Internal, ${targetNamespace})`,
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
