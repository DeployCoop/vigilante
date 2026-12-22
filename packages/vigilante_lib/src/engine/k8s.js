import fsSync from 'node:fs';
import os from 'node:os';
import path from 'node:path';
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
  if (process.env.KUBECONFIG) return process.env;
  // AB-16: do NOT force the host k3s kubeconfig alone — that hid every
  // ~/.kube/config context (k3d clusters) from resolution while some
  // executors ran without the env at all, so a context verified in one
  // file was executed against another. Merge both files (user config
  // first, host k3s second) so resolution and execution see the same
  // context set; every executor must use this one env (kubeEnv).
  try {
    const hostK3s = '/etc/rancher/k3s/k3s.yaml';
    const userConfig = path.join(os.homedir(), '.kube', 'config');
    const hasHost = fsSync.existsSync(hostK3s);
    const hasUser = fsSync.existsSync(userConfig);
    if (hasHost && hasUser) {
      return { ...process.env, KUBECONFIG: `${userConfig}:${hostK3s}` };
    }
    if (hasHost) return { ...process.env, KUBECONFIG: hostK3s };
  } catch {
    // Ignore fs check error; fall through to the ambient env.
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
  // Only the SOLE host file makes bare `default` unambiguous. A merged
  // KUBECONFIG (user config + host file, AB-16) may carry a user
  // `default` context for a different cluster, so it does not qualify.
  return env?.KUBECONFIG === '/etc/rancher/k3s/k3s.yaml';
}

// AB-15: bare `k3s` / host `default` contexts are the host k3s cluster,
// whose canonical vigilante name is 'axonwall-k3s' (config default).
// They must never satisfy a request for a differently-named cluster.
const HOST_K3S_CLUSTER_NAMES = new Set(['axonwall-k3s', 'k3s']);

const CONTEXT_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$/;

/** Validate a kubectl context name (AB-17: no flag-shaped values). */
export function assertValidContextName(context) {
  if (typeof context !== 'string' || !CONTEXT_NAME_RE.test(context)) {
    throw new Error(`Invalid kube context '${context}': expected a plain context name (no leading '-', whitespace, or '=').`);
  }
  return context;
}

/**
 * Validate caller-supplied ctxArgs (AB-17). Only a single
 * ['--context', name] / ['--kube-context', name] pair (or the
 * '--context=name' form) is accepted, normalized to
 * ['--context', name]. Anything else — extra flags, flag-shaped
 * values, non-strings — throws instead of reaching kubectl verbatim.
 */
export function validateCtxArgs(ctxArgs) {
  if (!Array.isArray(ctxArgs) || ctxArgs.length === 0) {
    throw new Error('ctxArgs must be a non-empty array like ["--context", "<name>"].');
  }
  if (ctxArgs.length === 1 && typeof ctxArgs[0] === 'string') {
    const m = ctxArgs[0].match(/^--(?:kube-)?context=(.+)$/);
    if (m) return ['--context', assertValidContextName(m[1])];
  }
  if (
    ctxArgs.length === 2 &&
    (ctxArgs[0] === '--context' || ctxArgs[0] === '--kube-context')
  ) {
    return ['--context', assertValidContextName(ctxArgs[1])];
  }
  throw new Error(`Invalid ctxArgs ${JSON.stringify(ctxArgs)}: expected exactly ["--context", "<name>"].`);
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
  const k3dCtx = contexts.includes(`k3d-${name}`) ? `k3d-${name}` : null;
  let k3sCtx = contexts.includes(`k3s-${name}`) ? `k3s-${name}` : null;
  if (!k3sCtx && HOST_K3S_CLUSTER_NAMES.has(name)) {
    // AB-15: bare generic contexts only for the host cluster itself.
    if (contexts.includes('k3s')) k3sCtx = 'k3s';
    else if (hostK3s && contexts.includes('default')) k3sCtx = 'default';
  }
  if (provider === 'k3d') return k3dCtx;
  if (provider === 'k3s') return k3sCtx;
  // AB-15: provider unknown and BOTH providers have a context for this
  // name — guessing (the old code preferred k3d) silently retargets a
  // k3s deployment to a same-named k3d cluster. Require the provider.
  if (k3dCtx && k3sCtx) {
    throw new Error(
      `Ambiguous cluster '${name}': both '${k3dCtx}' (k3d) and '${k3sCtx}' (k3s) contexts exist; ` +
      'provider is required to choose between them — refusing to guess.'
    );
  }
  return k3dCtx || k3sCtx;
}

/**
 * Resolve { ctxArgs, context, kubeEnv } for a named cluster/provider,
 * fail-closed (AB-2/AB-14/AB-15/AB-16). One kubeEnv is used for the
 * context listing and must be threaded into every subsequent
 * kubectl/helm execution for the same operation.
 */
export async function resolveClusterContext(clusterName, provider = null, kubeEnv = getKubeExecutionEnv()) {
  if (!clusterName) {
    throw new Error('resolveClusterContext: clusterName is required — refusing ambient-context operation.');
  }
  const ctxArgs = await getClusterContextArgs(clusterName, provider, kubeEnv);
  return { ctxArgs, context: ctxArgs[1], kubeContext: ctxArgs[1], kubeEnv };
}

/**
 * Shared option resolution for safeKubectlApply/ensureNamespace/certs
 * (AB-17): requireContext is the DEFAULT. Unnamed callers throw unless
 * they explicitly pass allowAmbient:true (legacy, audited callers
 * only). Caller ctxArgs/context are validated, never used verbatim.
 */
export async function resolveKubeContextOptions(options = {}, caller = 'k8s') {
  const kubeEnv = options.kubeEnv || options.env || getKubeExecutionEnv();
  if (Array.isArray(options.ctxArgs) && options.ctxArgs.length > 0) {
    const ctxArgs = validateCtxArgs(options.ctxArgs);
    return { ctxArgs, context: ctxArgs[1], kubeEnv };
  }
  if (options.context) {
    const context = assertValidContextName(String(options.context));
    return { ctxArgs: ['--context', context], context, kubeEnv };
  }
  if (options.clusterName || options.provider) {
    if (!options.clusterName) {
      throw new Error(`${caller}: clusterName is required with provider — refusing to guess a cluster name.`);
    }
    return resolveClusterContext(options.clusterName, options.provider || null, kubeEnv);
  }
  if (options.allowAmbient === true && options.requireContext !== true) {
    return { ctxArgs: [], context: null, kubeEnv };
  }
  throw new Error(
    `${caller}: clusterName/provider/context is required — refusing ambient-context operation. ` +
    'Pass allowAmbient:true only for an audited legacy caller.'
  );
}

export async function safeKubectlApply(yamlContent, options = {}) {
  const { maxRetries = 6, retryDelayMs = 1000, onLog = null, timeoutMs = KUBECTL_TIMEOUT_MS } = options;
  // AB-17: requireContext by default; unnamed = error unless the
  // caller explicitly opts into allowAmbient. ctxArgs/context are
  // validated; one kubeEnv threads resolution + execution (AB-16).
  const { ctxArgs, kubeEnv } = await resolveKubeContextOptions(options, 'safeKubectlApply');

  let lastError;
  for (let attempt = 1; attempt <= maxRetries; attempt++) {
    try {
      const { stdout } = await execa('kubectl', [
        ...ctxArgs,
        'apply',
        '-f', '-'
      ], {
        input: yamlContent,
        env: kubeEnv,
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
  // Validate the name before resolving any cluster: an invalid name is
  // rejected on its own terms (S9 — the UI sanitizer's contract is
  // enforced at the engine boundary), not masked by the ambient-context
  // error from cluster resolution. Valid names still resolve the named
  // cluster first (AB-17), even for 'default', so a missing/unnamed
  // context fails closed instead of silently creating the namespace on
  // the ambient cluster.
  if (namespace && namespace !== 'default' && !isValidDnsLabel(namespace)) {
    throw new Error(`Invalid namespace '${namespace}': expected a DNS label (lowercase alphanumerics and '-', 1-63 chars, starting and ending with an alphanumeric).`);
  }
  const { ctxArgs, kubeEnv } = await resolveKubeContextOptions(options, 'ensureNamespace');
  if (!namespace || namespace === 'default') {
    return;
  }

  const { onLog = null, timeoutMs = KUBECTL_TIMEOUT_MS } = options;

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
      await safeKubectlApply(stdout, { ...options, ctxArgs, kubeEnv });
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
    ctxArgs = await getClusterContextArgs(clusterName, provider, kubeEnv);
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
export async function getClusterContextArgs(clusterName = 'axonwall-k3s', provider = null, kubeEnv = getKubeExecutionEnv()) {
  let contexts;
  try {
    const { stdout } = await execa('kubectl', ['config', 'get-contexts', '-o', 'name'], { env: kubeEnv, timeout: KUBECTL_TIMEOUT_MS });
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
  const picked = pickClusterContext(contexts, clusterName, provider, kubeEnv);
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

/**
 * CDE-9: installed-ness from the Helm release, not from pod count
 * (a scaled-to-zero / pod-less install is still installed, and pods
 * from another release are not this module). Returns
 * { installed: true|false|null, releaseStatus, context } — null =
 * Unknown (cluster/context/helm unreachable), never a fabricated
 * false. A missing release on a reachable cluster is installed:false.
 */
export async function getHelmReleaseStatus({ releaseName, namespace, clusterName, provider = null, kubeEnv = getKubeExecutionEnv() }) {
  let context;
  try {
    ({ context } = await resolveClusterContext(clusterName, provider, kubeEnv));
  } catch (err) {
    return { installed: null, releaseStatus: null, context: null, error: err.message };
  }
  try {
    const { stdout } = await execa(
      'helm',
      ['status', releaseName, '-n', namespace, '--kube-context', context, '-o', 'json'],
      { env: kubeEnv, timeout: KUBECTL_TIMEOUT_MS }
    );
    const parsed = JSON.parse(stdout || '{}');
    return {
      installed: true,
      releaseStatus: parsed.info?.status || 'unknown',
      context,
      chart: parsed.chart?.metadata?.name || null,
      version: parsed.version ?? null
    };
  } catch (err) {
    const msg = `${err.stderr || ''} ${err.message || ''}`;
    if (/release: not found|not found/i.test(msg) && !/context|connection|refused|timeout|unreachable/i.test(msg)) {
      return { installed: false, releaseStatus: null, context };
    }
    return { installed: null, releaseStatus: null, context, error: err.message };
  }
}

/**
 * CDE-9 shared module status: resolver context (never hardcoded
 * k3d-<name>), installed from the Helm release, pods only for
 * readiness. Unknown stays Unknown with installed:null.
 */
export async function getModuleHelmStatus({
  id, name, namespace, releaseName, clusterName, provider = null,
  labelSelector = null, endpoints = []
}) {
  const kubeEnv = getKubeExecutionEnv();
  const release = await getHelmReleaseStatus({ releaseName, namespace, clusterName, provider, kubeEnv });
  if (release.installed === null) {
    return {
      id, name, namespace,
      installed: null,
      reachable: false,
      status: 'Unknown (cluster unreachable or context unresolved)',
      error: release.error || 'status unknown',
      pods: [],
      endpoints: []
    };
  }
  if (!release.installed) {
    return {
      id, name, namespace,
      installed: false,
      reachable: true,
      status: 'Not Installed',
      context: release.context,
      pods: [],
      endpoints: []
    };
  }
  let pods = [];
  try {
    const args = ['get', 'pods', '-n', namespace, '--context', release.context, '--request-timeout=3s', '-o', 'json'];
    if (labelSelector) args.push('-l', labelSelector);
    const { stdout } = await execa('kubectl', args, { env: kubeEnv, timeout: KUBECTL_TIMEOUT_MS });
    pods = (JSON.parse(stdout).items || []).map((pod) => ({
      name: pod.metadata.name,
      namespace: pod.metadata.namespace || namespace,
      phase: pod.status.phase,
      // Empty containerStatuses is not ready (CDE-9).
      ready: Array.isArray(pod.status.containerStatuses) &&
        pod.status.containerStatuses.length > 0 &&
        pod.status.containerStatuses.every((c) => c.ready),
      restarts: pod.status.containerStatuses?.reduce((acc, c) => acc + c.restartCount, 0) || 0
    }));
  } catch {
    // Release exists but pods unreadable: installed, readiness unknown.
    return {
      id, name, namespace,
      installed: true,
      reachable: false,
      status: 'Unknown (release present, pods unreadable)',
      context: release.context,
      releaseStatus: release.releaseStatus,
      pods: [],
      endpoints
    };
  }
  const allReady = pods.length > 0 && pods.every((pod) => pod.ready || pod.phase === 'Succeeded');
  return {
    id, name, namespace,
    installed: true,
    reachable: true,
    status: allReady ? 'Ready' : 'Deploying / Degraded',
    context: release.context,
    releaseStatus: release.releaseStatus,
    pods,
    endpoints
  };
}
