import fsSync from 'node:fs';
import { execa } from 'execa';
import { logger } from '../utils/logger.js';
import { isValidDnsLabel } from './config.js';

// Default per-attempt timeout for kubectl subprocesses (M-timeouts).
// The --request-timeout flags on read calls bound the API request, but a
// wedged kubectl binary or a stalled connection could still hang the
// process forever; execa's timeout bounds the whole subprocess. 30s is
// deliberately longer than the 2-5s request timeouts so the server-side
// timeout fires first on a slow-but-live API server.
export const KUBECTL_TIMEOUT_MS = 30000;

/**
 * Resolve execution environment for kubectl / helm so the in-house K3s
 * kubeconfig (/etc/rancher/k3s/k3s.yaml) is automatically used when present.
 * @returns {NodeJS.ProcessEnv}
 */
export function getKubeExecutionEnv() {
  if (!process.env.KUBECONFIG) {
    try {
      if (fsSync.existsSync('/etc/rancher/k3s/k3s.yaml')) {
        return {
          ...process.env,
          KUBECONFIG: '/etc/rancher/k3s/k3s.yaml',
        };
      }
    } catch {
      // Ignore fs check error
    }
  }
  return process.env;
}

/**
 * Apply Kubernetes manifest YAML with transient error retries.
 * Client-side OpenAPI schema validation stays ON (kubectl default):
 * `--validate=false` was previously passed unconditionally, which let
 * malformed manifests (e.g. field typos) slip through uncaught before
 * apply. A warming-up API server that cannot serve the OpenAPI schema
 * yet fails with "failed to download openapi", which the retry loop
 * below already treats as transient.
 * @param {string} yamlContent - YAML string to apply via stdin
 * @param {Object} [options] - Options
 * @param {number} [options.maxRetries=6] - Maximum retry attempts
 * @param {number} [options.retryDelayMs=1000] - Base delay between retries
 * @param {Function} [options.onLog] - Log callback
 * @returns {Promise<string>} - kubectl stdout
 */
/**
 * True when the effective kubeconfig is the host k3s single-cluster file.
 * Only then is the bare `default` context unambiguous: in
 * /etc/rancher/k3s/k3s.yaml, `default` IS the host k3s cluster. In a
 * general kubeconfig `default`/current-context may be any cluster, so
 * they are never accepted as a guess for a named cluster (V17/E2/E5).
 */
export function isHostK3sKubeconfig(env = getKubeExecutionEnv()) {
  return env?.KUBECONFIG === '/etc/rancher/k3s/k3s.yaml';
}

/**
 * Pick the context for a named cluster from a context list, or null.
 * Provider is a hard constraint (E3): a k3d request never resolves to a
 * k3s/default context and vice versa. With no provider, only the exact
 * k3d-<name>/k3s-<name> contexts (plus the host-k3s cases above) match.
 */
export function pickClusterContext(contexts, clusterName, provider = null, env = getKubeExecutionEnv()) {
  const name = String(clusterName || '').trim();
  if (!name || name.startsWith('-') || /\s/.test(name)) {
    throw new Error(`Invalid cluster name '${clusterName}': expected a non-empty name without whitespace or a leading '-'.`);
  }
  if (provider !== null && provider !== undefined && provider !== 'k3s' && provider !== 'k3d') {
    throw new Error(`Invalid cluster provider '${provider}': expected 'k3s', 'k3d', or null.`);
  }
  const hostK3s = isHostK3sKubeconfig(env);
  if (provider === 'k3d') {
    return contexts.includes(`k3d-${name}`) ? `k3d-${name}` : null;
  }
  if (provider === 'k3s') {
    if (contexts.includes(`k3s-${name}`)) return `k3s-${name}`;
    if (contexts.includes('k3s')) return 'k3s';
    if (hostK3s && contexts.includes('default')) return 'default';
    return null;
  }
  if (contexts.includes(`k3d-${name}`)) return `k3d-${name}`;
  if (contexts.includes(`k3s-${name}`)) return `k3s-${name}`;
  if (contexts.includes('k3s')) return 'k3s';
  if (hostK3s && contexts.includes('default')) return 'default';
  return null;
}

export async function safeKubectlApply(yamlContent, options = {}) {
  const { maxRetries = 6, retryDelayMs = 1000, onLog = null, timeoutMs = KUBECTL_TIMEOUT_MS } = options;
  // V17: a named cluster/provider/context MUST be honored. Previously
  // clusterName/provider were silently dropped and secret-bearing
  // manifests landed on the ambient current-context. Resolution now
  // happens before any apply and throws when the named context is
  // absent. Callers that name no cluster keep the legacy ambient
  // behaviour (deprecated: name the cluster), unless they pass
  // requireContext:true, in which case unnamed is also an error.
  let ctxArgs = [];
  if (Array.isArray(options.ctxArgs) && options.ctxArgs.length > 0) {
    ctxArgs = options.ctxArgs;
  } else if (options.context) {
    ctxArgs = ['--context', String(options.context)];
  } else if (options.clusterName || options.provider) {
    ctxArgs = await getClusterContextArgs(options.clusterName || 'axonwall-k3s', options.provider || null);
  } else if (options.requireContext) {
    throw new Error('safeKubectlApply: clusterName/provider/context is required (requireContext) — refusing ambient-context apply.');
  }

  let lastError;
  for (let attempt = 1; attempt <= maxRetries; attempt++) {
    try {
      const { stdout } = await execa('kubectl', [
        ...ctxArgs,
        'apply',
        '-f', '-'
      ], {
        input: yamlContent,
        env: getKubeExecutionEnv(),
        timeout: timeoutMs
      });
      return stdout;
    } catch (err) {
      lastError = err;
      const msg = err.message || '';
      const isTransient = msg.includes('failed to download openapi') ||
                          msg.includes('unable to handle the request') ||
                          msg.includes('connection refused') ||
                          msg.includes('i/o timeout') ||
                          msg.includes('EOF') ||
                          msg.includes('503 Service Unavailable');

      if (isTransient && attempt < maxRetries) {
        const waitMs = retryDelayMs * attempt;
        logger.warn('K8S:APPLY_RETRY', `Kubernetes API server transient error (attempt ${attempt}/${maxRetries}): ${msg}. Retrying in ${waitMs}ms...`);
        if (onLog) {
          onLog(`Kubernetes API server warming up (attempt ${attempt}/${maxRetries}). Retrying apply in ${(waitMs / 1000).toFixed(1)}s...`);
        }
        await new Promise((r) => setTimeout(r, waitMs));
      } else {
        throw err;
      }
    }
  }

  throw lastError;
}

/**
 * Ensure target Kubernetes namespace exists safely
 * @param {string} namespace - Target namespace name
 * @param {Object} [options] - Options
 */
export async function ensureNamespace(namespace = 'default', options = {}) {
  // V17: resolve/validate the named cluster first, even for 'default',
  // so a missing named context fails closed instead of silently
  // creating the namespace on the ambient cluster.
  let ctxArgs = [];
  if (Array.isArray(options.ctxArgs) && options.ctxArgs.length > 0) {
    ctxArgs = options.ctxArgs;
  } else if (options.context) {
    ctxArgs = ['--context', String(options.context)];
  } else if (options.clusterName || options.provider) {
    ctxArgs = await getClusterContextArgs(options.clusterName || 'axonwall-k3s', options.provider || null);
  } else if (options.requireContext) {
    throw new Error('ensureNamespace: clusterName/provider/context is required (requireContext) — refusing ambient-context namespace creation.');
  }
  if (!namespace || namespace === 'default') {
    return;
  }

  // A namespace is a DNS label: reject names kubectl would refuse (or
  // that arrived unsanitized from UI input) with a clear error instead
  // of passing them verbatim to kubectl create.
  if (!isValidDnsLabel(namespace)) {
    throw new Error(`Invalid namespace '${namespace}': expected a DNS label (lowercase alphanumerics and '-', 1-63 chars, starting and ending with an alphanumeric).`);
  }

  const { onLog = null, timeoutMs = KUBECTL_TIMEOUT_MS } = options;
  const kubeEnv = getKubeExecutionEnv();

  try {
    // Check if namespace already exists
    await execa('kubectl', [...ctxArgs, 'get', 'namespace', namespace, '--request-timeout=5s'], { env: kubeEnv, timeout: timeoutMs });
    return;
  } catch (getErr) {
    // Only NotFound means "create it". RBAC/transient/context errors
    // must surface, not be masked by a create attempt elsewhere.
    const msg = `${getErr.stderr || ''} ${getErr.message || ''}`;
    if (!/notfound|not found/i.test(msg)) throw getErr;
  }

  try {
    await execa('kubectl', [...ctxArgs, 'create', 'namespace', namespace], { env: kubeEnv, timeout: timeoutMs });
    if (onLog) onLog(`✔ Created Kubernetes namespace '${namespace}'.`);
  } catch (createErr) {
    const errMsg = createErr.message || '';
    if (errMsg.includes('AlreadyExists') || createErr.stderr?.includes('AlreadyExists')) {
      return;
    }

    // Fallback: apply via dry-run YAML with retries (validation stays on)
    try {
      const { stdout } = await execa('kubectl', [
        ...ctxArgs,
        'create', 'namespace', namespace,
        '--dry-run=client', '-o', 'yaml'
      ], { env: kubeEnv, timeout: timeoutMs });
      await safeKubectlApply(stdout, { ...options, ctxArgs });
    } catch (finalErr) {
      if (!finalErr.message?.includes('AlreadyExists')) {
        throw finalErr;
      }
    }
  }
}

/**
 * Wait for Kubernetes API server to be fully ready and responsive
 * @param {string} [clusterName='axonwall-k3s']
 * @param {number} [timeoutMs=60000]
 * @param {Function} [onLog]
 */
export async function waitForApiServerReady(clusterName = 'axonwall-k3s', timeoutMs = 60000, onLog = null, provider = null) {
  const startTime = Date.now();
  const kubeEnv = getKubeExecutionEnv();
  // Probe the NAMED cluster, not the ambient context. A cluster whose
  // context cannot be resolved is by definition not ready.
  let ctxArgs;
  try {
    ctxArgs = await getClusterContextArgs(clusterName, provider);
  } catch (err) {
    logger.warn('K8S:WAIT_READY', `Cannot resolve context for '${clusterName}': ${err.message}`);
    if (onLog) onLog(`[k8s] Cannot resolve kubectl context for '${clusterName}': ${err.message}`);
    return false;
  }
  logger.info('K8S:WAIT_READY', `Waiting for Kubernetes API server '${clusterName}' to become ready...`);

  while (Date.now() - startTime < timeoutMs) {
    try {
      const { stdout } = await execa('kubectl', [
        ...ctxArgs,
        'get', '--raw', '/readyz',
        '--request-timeout=3s'
      ], { env: kubeEnv, timeout: KUBECTL_TIMEOUT_MS });
      if (stdout && stdout.trim() === 'ok') {
        logger.info('K8S:READY', `Kubernetes API server '${clusterName}' /readyz returned ok.`);
        return true;
      }
    } catch {
      // API server not ready yet
    }

    try {
      const { stdout } = await execa('kubectl', [
        ...ctxArgs,
        'get', 'namespaces',
        '--request-timeout=3s'
      ], { env: kubeEnv, timeout: KUBECTL_TIMEOUT_MS });
      if (stdout && stdout.includes('default')) {
        logger.info('K8S:READY', `Kubernetes API server '${clusterName}' listed namespaces successfully.`);
        return true;
      }
    } catch {
      // Still warming up
    }

    await new Promise((r) => setTimeout(r, 1500));
  }

  return false;
}

/**
 * Resolve kubectl context arguments dynamically for k3s and k3d
 * @param {string} [clusterName='axonwall-k3s']
 * @param {string} [provider=null]
 * @returns {Promise<string[]>}
 */
export async function getClusterContextArgs(clusterName = 'axonwall-k3s', provider = null) {
  let contexts;
  try {
    const { stdout } = await execa('kubectl', ['config', 'get-contexts', '-o', 'name'], { env: getKubeExecutionEnv(), timeout: KUBECTL_TIMEOUT_MS });
    contexts = stdout.split('\n').map(c => c.trim()).filter(Boolean);
  } catch (err) {
    // M2: a failed context lookup must ERROR, never silently return []
    // (ambient current context). A bad KUBECONFIG used to make every
    // caller read whatever cluster happened to be current, with no
    // error flag. Callers that need a degraded result catch this
    // themselves; nothing here guesses a context.
    throw new Error(`Unable to resolve kubectl context for cluster '${clusterName}': ${err.message}`);
  }
  // E5/V17: a successful listing with NO matching context also throws.
  // Returning [] here made every caller spreading the result run
  // against the ambient current-context — the original wrong-cluster
  // bug, reachable whenever kubeconfig was readable but the named
  // cluster was absent/renamed. Provider is a constraint (E3), and
  // 'default'/current-context are never guessed (see
  // pickClusterContext for the single host-k3s exception).
  const picked = pickClusterContext(contexts, clusterName, provider);
  if (!picked) {
    throw new Error(
      `No kubectl context found for cluster '${clusterName}'` +
      `${provider ? ` (provider '${provider}')` : ''}. ` +
      `Available contexts: ${contexts.length ? contexts.join(', ') : '(none)'}. ` +
      'Refusing to fall back to the ambient current-context.'
    );
  }
  return ['--context', picked];
}
