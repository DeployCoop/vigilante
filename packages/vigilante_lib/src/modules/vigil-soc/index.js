import { execa } from 'execa';
import crypto from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import fs from 'node:fs/promises';
import { BaseModule } from '../base.js';
import { execStream } from '../../utils/exec.js';
import { applyK8sTlsSecret } from '../../engine/certs.js';
import { ensureNamespace, getClusterContextArgs, getKubeExecutionEnv, getModuleHelmStatus } from '../../engine/k8s.js';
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
    const stat = await fs.lstat(passwordFile);
    if (stat.isSymbolicLink() || !stat.isFile()) {
      throw new Error(`Refusing to use Vigil Postgres password file '${passwordFile}': not a regular file`);
    }
    const existing = (await fs.readFile(passwordFile, 'utf8')).trim();
    if (existing) {
      await fs.chmod(passwordFile, 0o600).catch(() => {});
      return existing;
    }
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
    // No stored password yet — generate one below.
  }
  const password = crypto.randomBytes(24).toString('base64url');
  await fs.mkdir(path.dirname(passwordFile), { recursive: true, mode: 0o700 });
  await fs.writeFile(passwordFile, `${password}\n`, { mode: 0o600, flag: 'wx' });
  return password;
}

const DNS_LABEL_RE = /^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/;
function assertVigilNamespace(ns) {
  if (!DNS_LABEL_RE.test(ns) || ns.length > 63) throw new Error(`Invalid namespace '${ns}': expected a DNS label`);
  return ns;
}
async function resolveVigilKubeContext(clusterName, provider, kubeEnv = getKubeExecutionEnv()) {
  const ctxArgs = await getClusterContextArgs(clusterName, provider || null, kubeEnv);
  const kubeContext = ctxArgs[ctxArgs.indexOf('--context') + 1];
  if (!kubeContext) throw new Error(`Could not resolve kube context for cluster '${clusterName}'; refusing ambient context`);
  return { ctxArgs, kubeContext };
}

export async function resolveVigilSocPostgresPassword() {
  return resolveVigilPostgresPassword(getVigilPostgresPasswordFile());
}

// FG-9: JWT secret + agent internal token are generated once,
// persisted 0600, and reused — the chart ships empty defaults and
// DEV_MODE=false, so a default install never signs JWTs or
// authenticates /internal calls with repo-public secrets.
export function getVigilSecretFile(name) {
  return path.join(getVigilanteConfigDir(), 'vigil-soc', name);
}

export async function resolveVigilSocSecret(name, provided = null) {
  if (provided) return provided;
  return resolveVigilPostgresPassword(getVigilSecretFile(name));
}

// The vendored chart declares three conditional subchart dependencies
// (bitnami postgresql/redis, otelCollector — all disabled by default in
// values) but ships no charts/ directory, and Helm refuses to render or
// install a chart whose declared dependencies are missing even when every
// condition is false ("found in Chart.yaml, but missing in charts/
// directory"). So the install path copies the chart to a temp dir and runs
// `helm dependency build` there: the source tree is never mutated, no
// subchart tarballs are committed, and a fetch failure (offline operator,
// dead chart repo) aborts the install with the helm error instead of
// being swallowed. Caller must invoke cleanup() when done.
export async function prepareVigilChartForInstall({ onLog = null, env = undefined } = {}) {
  const sourceChartPath = path.join(__dirname, 'charts', 'vigil');
  const stagingDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-vigil-chart-'));
  const chartPath = path.join(stagingDir, 'vigil');
  try {
    await fs.cp(sourceChartPath, chartPath, { recursive: true });
    if (onLog) onLog('[vigil-soc] Fetching chart dependencies (helm dependency build) into a staging copy...');
    await execStream('helm', ['dependency', 'build', chartPath], { onLog, env });
  } catch (err) {
    await fs.rm(stagingDir, { recursive: true, force: true });
    throw new Error(
      `vigil-soc: helm dependency build failed for the vendored vigil chart ` +
      `(subcharts are not vendored; install needs network access to the chart repositories): ${err.message}`
    );
  }
  return {
    chartPath,
    cleanup: async () => { await fs.rm(stagingDir, { recursive: true, force: true }); }
  };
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
    provider: providerArg = null,
    options = {}
  }) {
    const targetNamespace = assertVigilNamespace(namespace || options?.namespace || this.namespace);
    const targetTlsSecret = `${targetNamespace}-tls`;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'vigil-soc';
    const releaseName = isStandardNs ? 'vigil' : `${targetNamespace}-vigil`;
    const ingressHost = isStandardNs ? `vigil.${domain}` : `${targetNamespace}-vigil.${domain}`;
    const provider = providerArg || options?.provider || null;
    const kubeEnv = getKubeExecutionEnv();
    // V17/V23: resolve the named cluster first; never ambient.
    const { ctxArgs, kubeContext } = await resolveVigilKubeContext(clusterName, provider, kubeEnv);

    if (onLog) onLog(`[vigil-soc] Preparing namespace '${targetNamespace}' on cluster '${clusterName}' (context '${kubeContext}')...`);

    // 1. Ensure namespace exists safely
    await ensureNamespace(targetNamespace, { onLog, clusterName, provider, ctxArgs, kubeEnv, requireContext: true });

    // 2. Inject mkcert TLS secret for Ingress into target namespace
    if (certPath && keyPath) {
      if (onLog) onLog(`[vigil-soc] Injecting mkcert TLS secret '${targetTlsSecret}' into namespace '${targetNamespace}'...`);
      await applyK8sTlsSecret({
        namespace: targetNamespace,
        secretName: targetTlsSecret,
        certPath,
        keyPath,
        onLog,
        clusterName,
        provider,
        ctxArgs,
        kubeEnv,
        requireContext: true
      });
    }

    // 3. Install Vigil AI-Native SOC Platform (Backend, Daemon, LLM Worker, Agent Worker, Postgres, Redis)
    if (onLog) onLog(`[vigil-soc] Deploying Vigil AI SOC '${releaseName}' (Ingress: https://${ingressHost})...`);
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
          provider,
          onLog
        });
      }

      // The Postgres password travels via a generated override values file
      // (-f AFTER the module values, so it wins) — never --set, whose
      // values are visible in `ps` and land in the exec log. The override
      // is removed after install; the password itself lives in the
      // persisted 0600 file.
      const postgresPassword = await resolveVigilSocPostgresPassword();
      const jwtSecretKey = await resolveVigilSocSecret('jwt-secret-key', options?.jwtSecretKey || null);
      const agentInternalToken = await resolveVigilSocSecret('agent-internal-token', options?.agentInternalToken || null);
      // The chart requires vigilAppPassword (vigil_app role) and refuses any
      // two of owner/app/agent passwords being equal; generate + persist both
      // role passwords like the owner password instead of leaving the install
      // to fail the chart's required check.
      const vigilAppPassword = await resolveVigilSocSecret('vigil-app-password', options?.vigilAppPassword || null);
      const vigilAgentPassword = await resolveVigilSocSecret('vigil-agent-password', options?.vigilAgentPassword || null);
      if (vigilAppPassword === postgresPassword || vigilAgentPassword === postgresPassword || vigilAgentPassword === vigilAppPassword) {
        throw new Error('vigil-soc: generated Postgres role passwords must all differ; remove the colliding file under the vigilante config dir (vigil-soc/*password*) and retry');
      }
      const passwordsOverrideDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-vigil-soc-passwords-'));
      const passwordsOverridePath = path.join(passwordsOverrideDir, 'passwords.yaml');
      await fs.writeFile(passwordsOverridePath, [
        '# Generated by vigilante at install time. Holds the random Vigil',
        '# Postgres password — do not commit, do not print. Removed after install.',
        'secrets:',
        `  postgresPassword: ${JSON.stringify(postgresPassword)}`,
        `  vigilAppPassword: ${JSON.stringify(vigilAppPassword)}`,
        `  vigilAgentPassword: ${JSON.stringify(vigilAgentPassword)}`,
        `  jwtSecretKey: ${JSON.stringify(jwtSecretKey)}`,
        `  agentInternalToken: ${JSON.stringify(agentInternalToken)}`,
        'config:',
        // FG-9: DEV_MODE off unless the operator explicitly opts in.
        `  DEV_MODE: ${JSON.stringify(options?.devMode === true ? 'true' : 'false')}`,
        ''
      ].join('\n'), { mode: 0o600 });

      let ldapResult = { enabled: Boolean(ldapPrep.enabled), ok: !ldapPrep.enabled };
      let chartPrep = null;
      try {
        // Stage a dependency-built copy of the chart (see
        // prepareVigilChartForInstall); helm refuses the vendored tree as-is.
        chartPrep = await prepareVigilChartForInstall({ onLog, env: kubeEnv });
        const vigilArgs = [
          'upgrade', '--install', releaseName, chartPrep.chartPath,
          '--version', VIGIL_CHART_VERSION,
          '--namespace', targetNamespace,
          '--kube-context', kubeContext,
          '--wait', '--atomic',
          '--timeout', options?.timeout || '10m',
          ...vigilValuesArgs,
          '--values', passwordsOverridePath,
          ...(ldapPrep.enabled && ldapPrep.helmValuesFile ? ['-f', ldapPrep.helmValuesFile] : [])
        ];
        await execStream('helm', vigilArgs, { onLog, env: kubeEnv });

        if (ldapPrep.enabled) {
          try {
            const fin = await finalizeVigilSocLdapPostHelm({
              namespace: targetNamespace,
              releaseName,
              ingressHost,
              domain,
              clusterName,
              provider,
              ldapCfg: ldapPrep.ldapCfg,
              podLdapTarget: ldapPrep.podLdapTarget,
              onLog
            });
            ldapResult = { enabled: true, ok: fin?.ok !== false, sync: fin?.sync || null };
            if (!ldapResult.ok && options?.strictLdapSync) {
              throw new Error('Vigil LDAP/SCIM finalize reported partial success (ok:false)');
            }
          } catch (ldapErr) {
            if (options?.strictLdapSync) throw ldapErr;
            ldapResult = { enabled: true, ok: false, error: ldapErr.message };
          }
        }

        // V23: success is claimed only after Helm AND LDAP finalize.
        const ok = ldapResult.ok;
        if (onLog) {
          if (ok) {
            onLog(`[vigil-soc] Successfully deployed Vigil AI SOC in namespace '${targetNamespace}'! Ingress: https://${ingressHost}`);
          } else {
            onLog(`[vigil-soc] PARTIAL: Helm release deployed in namespace '${targetNamespace}' but LDAP/SCIM integration did not complete (${ldapResult.error || 'partial sync'}). Ingress: https://${ingressHost}`);
          }
          onLog(`[vigil-soc] Postgres password stored 0600 at ${getVigilPostgresPasswordFile()}; it is not printed.`);
        }
        return { ok, partial: !ok, namespace: targetNamespace, releaseName, ingressHost, ldap: ldapResult };
      } finally {
        if (chartPrep) await chartPrep.cleanup();
        await fs.rm(passwordsOverrideDir, { recursive: true, force: true });
        await ldapPrep.cleanup();
      }
    } finally {
      await vigilValuesArgs.cleanup();
    }
  }

  /**
   * Uninstall vigil-soc and optionally delete its namespace
   */
  async uninstall({ clusterName = 'vigilante-dev', namespace = null, domain = 'vigilante.local', onLog = null, deleteNamespace = false, provider: providerArg = null, options = {} } = {}) {
    const targetNamespace = assertVigilNamespace(namespace || this.namespace);
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'vigil-soc';
    const releaseName = isStandardNs ? 'vigil' : `${targetNamespace}-vigil`;
    const ingressHost = isStandardNs ? `vigil.${domain}` : `${targetNamespace}-vigil.${domain}`;
    const provider = providerArg || options?.provider || null;
    const kubeEnv = getKubeExecutionEnv();
    const { ctxArgs, kubeContext } = await resolveVigilKubeContext(clusterName, provider, kubeEnv);
    const errors = [];
    const steps = { ldapCleanup: 'pending', helm: 'pending', namespace: 'skipped' };

    if (onLog) onLog(`[vigil-soc] Uninstalling Vigil AI SOC from namespace '${targetNamespace}' (context '${kubeContext}')...`);
    try {
      const cleanup = await cleanupVigilSocLdapIntegration({
        namespace: targetNamespace,
        clusterName,
        provider,
        ingressHost,
        onLog
      });
      steps.ldapCleanup = cleanup?.ok === false ? 'partial' : 'done';
      if (cleanup?.ok === false) errors.push(`LDAP cleanup partial: ${(cleanup.failures || []).join('; ') || 'see log'}`);
      for (const w of cleanup?.warnings || []) if (onLog) onLog(`[vigil-soc] Cleanup warning: ${w}`);
    } catch (err) {
      steps.ldapCleanup = 'failed';
      errors.push(`LDAP cleanup failed: ${err.message}`);
    }
    try {
      await execa('helm', ['uninstall', releaseName, '-n', targetNamespace, '--kube-context', kubeContext], { env: kubeEnv });
      steps.helm = 'done';
    } catch (err) {
      const msg = `${err.stderr || ''} ${err.message || ''}`;
      if (/not found|no such release/i.test(msg)) {
        steps.helm = 'absent';
      } else {
        steps.helm = 'failed';
        errors.push(`helm uninstall failed: ${err.message}`);
      }
    }

    if (deleteNamespace) {
      if (['default', 'kube-system', 'kube-public', 'kube-node-lease'].includes(targetNamespace)) {
        errors.push(`refusing to delete system namespace '${targetNamespace}'`);
        steps.namespace = 'refused';
      } else if (steps.helm === 'failed') {
        // Do not delete the namespace out from under a failed release removal.
        steps.namespace = 'skipped-helm-failed';
      } else {
        if (onLog) onLog(`[vigil-soc] Deleting namespace '${targetNamespace}'...`);
        try {
          await execa('kubectl', [...ctxArgs, 'delete', 'namespace', targetNamespace, '--timeout=60s', '--ignore-not-found=true'], { env: kubeEnv });
          steps.namespace = 'done';
        } catch (err) {
          steps.namespace = 'failed';
          errors.push(`namespace delete failed: ${err.message}`);
        }
      }
    }
    const result = { ok: errors.length === 0, success: errors.length === 0, namespace: targetNamespace, releaseName, steps, errors };
    if (errors.length) {
      const err = new Error(`vigil-soc uninstall incomplete: ${errors.join('; ')}`);
      err.result = result;
      throw err;
    }
    return result;
  }

  /**
   * Check status of vigil-soc components in target namespace
   */
  async status({ domain = 'vigilante.local', clusterName = 'vigilante-dev', namespace = null, provider = null, options = {} } = {}) {
    const targetNamespace = namespace || this.namespace;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'vigil-soc';
    const releaseName = isStandardNs ? 'vigil' : `${targetNamespace}-vigil`;
    const result = await getModuleHelmStatus({
      id: this.id, name: this.name, namespace: targetNamespace, releaseName,
      clusterName, provider: provider || options?.provider || null,
      endpoints: await this.getEndpoints({ domain, namespace: targetNamespace }).catch(() => [])
    });
    return { ...result, endpoints: result.installed ? result.endpoints : [] };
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
