import { execa } from 'execa';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import fs from 'node:fs/promises';
import { BaseModule } from '../base.js';
import { applyK8sTlsSecret } from '../../engine/certs.js';
import { ensureNamespace, getClusterContextArgs, getKubeExecutionEnv } from '../../engine/k8s.js';
import { resolveChartValuesArgs, renderTemplate } from '../../engine/helm.js';
import { generateDynamicFlag } from '../../engine/kctf.js';
import { logger } from '../../utils/logger.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const DNS_LABEL_RE = /^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/;
function assertKctfNamespace(ns) {
  if (!DNS_LABEL_RE.test(ns) || ns.length > 63) throw new Error(`Invalid namespace '${ns}': expected a DNS label`);
  return ns;
}
async function resolveKctfModuleCtx(clusterName, provider) {
  const ctxArgs = await getClusterContextArgs(clusterName, provider || null);
  const kubeContext = ctxArgs[ctxArgs.indexOf('--context') + 1];
  if (!kubeContext) throw new Error(`Could not resolve kube context for cluster '${clusterName}'; refusing ambient/hardcoded context`);
  return { ctxArgs, kubeContext };
}

export class KCTFModule extends BaseModule {
  constructor() {
    super({
      id: 'kctf',
      name: 'kCTF (Capture The Flag Platform)',
      description: 'Google kCTF Challenge Infrastructure & Isolation Platform with nsjail, PoW & Ingress',
      category: 'ctf',
      version: '1.0.0',
      dependencies: [],
      defaultEnabled: false
    });
    this.namespace = 'kctf';
    this.tlsSecretName = 'kctf-tls';
  }

  /**
   * Install kCTF CRD, Controller, Web Portal & Starter Challenges into target namespace
   */
  async install({
    domain = 'vigilante.local',
    certPath = null,
    keyPath = null,
    clusterName = 'vigilante-dev',
    namespace = null,
    onLog = null,
    options = {}
  }) {
    const targetNamespace = assertKctfNamespace(namespace || options?.namespace || this.namespace);
    const provider = options?.provider || null;
    const { ctxArgs, kubeContext } = await resolveKctfModuleCtx(clusterName, provider);
    const kubeEnv = getKubeExecutionEnv();
    const installErrors = [];
    const targetTlsSecret = `${targetNamespace}-tls`;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'kctf';
    const ingressHost = isStandardNs ? `kctf.${domain}` : `${targetNamespace}-kctf.${domain}`;
    const ctfHost = isStandardNs ? `ctf.${domain}` : `${targetNamespace}-ctf.${domain}`;

    if (onLog) {
      onLog(`[kctf] Preparing kCTF environment in namespace '${targetNamespace}' on cluster '${clusterName}'...`);
    }

    // 1. Ensure target namespace exists safely
    await ensureNamespace(targetNamespace, { onLog, clusterName, provider, ctxArgs, requireContext: true });

    // 2. Inject TLS certificate for Ingress
    if (certPath && keyPath) {
      if (onLog) onLog(`[kctf] Injecting mkcert TLS secret '${targetTlsSecret}' into namespace '${targetNamespace}'...`);
      await applyK8sTlsSecret({
        namespace: targetNamespace,
        secretName: targetTlsSecret,
        certPath,
        keyPath,
        onLog,
        clusterName,
        provider,
        ctxArgs,
        requireContext: true
      });
    }

    // 3. Apply challenges.kctf.dev CustomResourceDefinition
    const crdPath = path.join(__dirname, 'manifests', '00-crd-challenges.yaml');
    try {
      await fs.access(crdPath);
      if (onLog) onLog('[kctf] Applying kctf.dev/v1 Challenge CustomResourceDefinition (CRD)...');
      await execa('kubectl', [...ctxArgs, 'apply', '-f', crdPath], { env: kubeEnv });
    } catch (err) {
      installErrors.push(`CRD apply failed: ${err.message}`); if (onLog) onLog(`[kctf] Warning: Could not apply CRD: ${err.message}`);
    }

    // 4. Apply RBAC Manifest (with parameterized namespace)
    const rbacPath = path.join(__dirname, 'manifests', '01-rbac.yaml');
    try {
      const rawRbac = await fs.readFile(rbacPath, 'utf8');
      const renderedRbac = rawRbac.replace(/namespace: kctf/g, `namespace: ${targetNamespace}`);
      if (onLog) onLog(`[kctf] Applying Controller RBAC in namespace '${targetNamespace}'...`);
      await execa('kubectl', [...ctxArgs, 'apply', '-f', '-'], {
        input: renderedRbac, env: kubeEnv
      });
    } catch (err) {
      installErrors.push(`RBAC apply failed: ${err.message}`); if (onLog) onLog(`[kctf] Warning: Could not apply RBAC: ${err.message}`);
    }

    // 5. Apply Portal, Deployment, Service & Ingress Manifest
    const portalPath = path.join(__dirname, 'manifests', '02-kctf-portal.yaml');
    try {
      const rawPortal = await fs.readFile(portalPath, 'utf8');
      const renderedPortal = renderTemplate(rawPortal, {
        domain,
        tlsSecretName: targetTlsSecret,
        namespace: targetNamespace,
        clusterName
      }).replace(/namespace: kctf/g, `namespace: ${targetNamespace}`);

      if (onLog) onLog(`[kctf] Deploying kCTF Challenge Explorer & Web Portal (Ingress: https://${ingressHost})...`);
      await execa('kubectl', [...ctxArgs, 'apply', '-n', targetNamespace, '-f', '-'], {
        input: renderedPortal, env: kubeEnv
      });
    } catch (err) {
      installErrors.push(`portal deploy failed: ${err.message}`); if (onLog) onLog(`[kctf] Warning: Could not deploy portal: ${err.message}`);
    }

    // 6. Deploy Starter Challenges (Web & Pwn sandbox)
    // PR #94 leftover: the sample manifest carries no real flags — each
    // {{KCTF_FLAG:<challenge-id>}} placeholder is replaced here, at
    // install time, with a fresh cryptographically random flag per
    // challenge id (the same flag for every occurrence of the same id,
    // so a Challenge CRD and its Deployment agree). The generated flags
    // live only in the applied cluster manifests; they are never written
    // back to the file and never printed. An unreplaced placeholder
    // fails the install loudly instead of deploying a challenge whose
    // flag is the literal placeholder string.
    const challengesPath = path.join(__dirname, 'manifests', '03-sample-challenges.yaml');
    try {
      const rawChallenges = await fs.readFile(challengesPath, 'utf8');
      const generatedFlags = new Map();
      const renderedChallenges = rawChallenges
        .replace(/namespace: kctf/g, `namespace: ${targetNamespace}`)
        .replace(/\{\{KCTF_FLAG:([a-z0-9-]+)\}\}/g, (_match, challengeId) => {
          if (!generatedFlags.has(challengeId)) {
            generatedFlags.set(challengeId, generateDynamicFlag('kctf', challengeId));
          }
          return generatedFlags.get(challengeId);
        });
      if (renderedChallenges.includes('{{KCTF_FLAG:')) {
        throw new Error('Unreplaced {{KCTF_FLAG:...}} placeholder remains in the starter challenges manifest');
      }
      if (onLog) onLog(`[kctf] Deploying built-in starter CTF challenges (web-flag-leak, pwn-nsjail-echo)...`);
      await execa('kubectl', [...ctxArgs, 'apply', '-n', targetNamespace, '-f', '-'], {
        input: renderedChallenges, env: kubeEnv
      });
      if (onLog) onLog(`[kctf] Generated fresh flags for ${generatedFlags.size} starter challenges (kept in the cluster manifests, not printed).`);
    } catch (err) {
      // An unreplaced placeholder is a flag-integrity failure, not a
      // skippable starter-challenge hiccup: fail the install loudly
      // instead of reporting success with placeholder-flag challenges.
      if (/placeholder/i.test(err.message)) throw err;
      installErrors.push(`starter challenges failed: ${err.message}`);
      if (onLog) onLog(`[kctf] Note: Starter challenges failed: ${err.message}`);
    }

    if (installErrors.length) {
      const err = new Error(`kCTF install incomplete in namespace '${targetNamespace}': ${installErrors.join('; ')}`);
      err.result = { ok: false, partial: true, namespace: targetNamespace, errors: installErrors };
      throw err;
    }
    if (onLog) {
      onLog(`[kctf] Successfully deployed kCTF Platform in namespace '${targetNamespace}'! Web: https://${ingressHost} | Event: https://${ctfHost}`);
    }
    return { ok: true, namespace: targetNamespace, ingressHost, ctfHost };
  }

  /**
   * Uninstall kCTF and optionally clean up namespace
   */
  async uninstall({ clusterName = 'vigilante-dev', namespace = null, onLog = null, deleteNamespace = false, provider: providerArg = null, options = {} } = {}) {
    const targetNamespace = assertKctfNamespace(namespace || this.namespace);
    const provider = providerArg || options?.provider || null;
    const { ctxArgs } = await resolveKctfModuleCtx(clusterName, provider);
    const kubeEnv = getKubeExecutionEnv();
    const errors = [];

    if (onLog) onLog(`[kctf] Uninstalling kCTF Platform from namespace '${targetNamespace}'...`);

    const manifests = [
      path.join(__dirname, 'manifests', '03-sample-challenges.yaml'),
      path.join(__dirname, 'manifests', '02-kctf-portal.yaml'),
      path.join(__dirname, 'manifests', '01-rbac.yaml')
    ];

    for (const mPath of manifests) {
      try {
        // Sample manifest carries {{KCTF_FLAG:...}} placeholders; delete
        // by file still identifies objects by kind/name/namespace.
        await execa('kubectl', [...ctxArgs, 'delete', '-f', mPath, '-n', targetNamespace, '--ignore-not-found=true'], { env: kubeEnv });
      } catch (err) {
        errors.push(`delete ${path.basename(mPath)} failed: ${err.message}`);
      }
    }

    if (deleteNamespace) {
      if (['default', 'kube-system', 'kube-public', 'kube-node-lease'].includes(targetNamespace)) {
        errors.push(`refusing to delete system namespace '${targetNamespace}'`);
      } else if (errors.length) {
        errors.push('namespace deletion skipped: manifest deletion failed');
      } else {
        if (onLog) onLog(`[kctf] Deleting namespace '${targetNamespace}'...`);
        try {
          await execa('kubectl', [...ctxArgs, 'delete', 'namespace', targetNamespace, '--timeout=60s', '--ignore-not-found=true'], { env: kubeEnv });
        } catch (err) {
          errors.push(`namespace delete failed: ${err.message}`);
        }
      }
    }
    const result = { ok: errors.length === 0, success: errors.length === 0, namespace: targetNamespace, errors };
    if (errors.length) {
      const err = new Error(`kCTF uninstall incomplete: ${errors.join('; ')}`);
      err.result = result;
      throw err;
    }
    return result;
  }

  /**
   * Check status of kCTF components and active challenges
   */
  async status({ domain = 'vigilante.local', clusterName = 'vigilante-dev', namespace = null, provider = null, options = {} } = {}) {
    const targetNamespace = namespace || this.namespace;

    try {
      const { ctxArgs } = await resolveKctfModuleCtx(clusterName, provider || options?.provider || null);
      const { stdout: podsJson } = await execa('kubectl', [
        ...ctxArgs,
        'get', 'pods',
        '-n', targetNamespace,
        '--request-timeout=3s',
        '-o', 'json'
      ], { env: getKubeExecutionEnv() });

      const parsed = JSON.parse(podsJson);
      const pods = (parsed.items || []).map(p => ({
        name: p.metadata.name,
        namespace: p.metadata.namespace || targetNamespace,
        phase: p.status.phase,
        ready: Array.isArray(p.status.containerStatuses) && p.status.containerStatuses.length > 0 && p.status.containerStatuses.every(c => c.ready),
        restarts: p.status.containerStatuses?.reduce((acc, c) => acc + c.restartCount, 0) || 0
      }));

      // Query challenges
      let challenges = [];
      try {
        const { stdout: chalJson } = await execa('kubectl', [
          ...ctxArgs,
          'get', 'challenges.kctf.dev',
          '-n', targetNamespace,
          '--request-timeout=3s',
          '-o', 'json'
        ], { env: getKubeExecutionEnv() });
        const parsedChals = JSON.parse(chalJson);
        challenges = (parsedChals.items || []).map(c => ({
          name: c.metadata.name,
          category: c.spec?.category || 'misc',
          deployed: c.spec?.deployed ?? true,
          pow: c.spec?.powDifficultySeconds || 0,
          ports: c.spec?.network?.ports || []
        }));
      } catch {
        // CRD not applied yet
      }

      const isInstalled = pods.length > 0;
      const allReady = isInstalled && pods.every(p => p.ready || p.phase === 'Succeeded');

      return {
        id: this.id,
        name: this.name,
        namespace: targetNamespace,
        installed: isInstalled,
        reachable: true,
        status: allReady ? 'Ready' : isInstalled ? 'Deploying / Running' : 'Not Installed',
        pods,
        challenges,
        endpoints: await this.getEndpoints({ domain, namespace: targetNamespace })
      };
    } catch (err) {
      return {
        id: this.id,
        name: this.name,
        namespace: targetNamespace,
        installed: false,
        reachable: false,
        status: 'Unknown (cluster unreachable or context unresolved)',
        error: err.message,
        pods: [],
        challenges: [],
        endpoints: []
      };
    }
  }

  /**
   * List accessible web and challenge endpoints for kCTF
   */
  async getEndpoints({ domain = 'vigilante.local', namespace = null } = {}) {
    const targetNamespace = namespace || this.namespace;
    const isStandardNs = targetNamespace === 'default' || targetNamespace === 'kctf';
    const webUrl = isStandardNs ? `https://kctf.${domain}` : `https://${targetNamespace}-kctf.${domain}`;
    const ctfUrl = isStandardNs ? `https://ctf.${domain}` : `https://${targetNamespace}-ctf.${domain}`;

    return [
      {
        name: `kCTF Challenge Explorer & Web Portal (${targetNamespace})`,
        url: webUrl,
        namespace: targetNamespace,
        description: 'Web dashboard listing active challenges, port bindings, categories, and connection guides'
      },
      {
        name: `kCTF Event Ingress Endpoint (${targetNamespace})`,
        url: ctfUrl,
        namespace: targetNamespace,
        description: 'Direct competitor ingress hostname for CTF challenge routing and reverse proxy'
      },
      {
        name: `kCTF Pwn Sandbox (pwn-nsjail-echo)`,
        url: `nc ${domain} 31337`,
        namespace: targetNamespace,
        description: 'Sample sandboxed TCP binary running isolated via nsjail container'
      }
    ];
  }

  /**
   * Helper to retrieve all active challenges as structured objects
   */
  async listChallenges({ clusterName = 'vigilante-dev', namespace = null, provider = null } = {}) {
    const targetNamespace = namespace || this.namespace;
    const { ctxArgs } = await resolveKctfModuleCtx(clusterName, provider);
    try {
      const { stdout } = await execa('kubectl', [
        ...ctxArgs,
        'get', 'challenges.kctf.dev',
        '-n', targetNamespace,
        '-o', 'json'
      ], { env: getKubeExecutionEnv() });
      const data = JSON.parse(stdout);
      return (data.items || []).map(item => ({
        name: item.metadata.name,
        category: item.spec?.category || 'misc',
        deployed: item.spec?.deployed ?? true,
        powDifficultySeconds: item.spec?.powDifficultySeconds || 0,
        ports: item.spec?.network?.ports || [],
        createdAt: item.metadata.creationTimestamp
      }));
    } catch (err) {
      // A failed query is not an empty challenge list.
      throw new Error(`Failed to list kCTF challenges in namespace '${targetNamespace}': ${err.message}`);
    }
  }
}
