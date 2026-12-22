import { execa } from 'execa';
import fsSync from 'node:fs';
import { execStream, commandExists } from '../utils/exec.js';
import { logger } from '../utils/logger.js';
import { waitForApiServerReady, getClusterContextArgs, getKubeExecutionEnv, pickClusterContext, resolveClusterContext, KUBECTL_TIMEOUT_MS } from './k8s.js';
import { assertCliTarget } from './config.js';

export { getClusterContextArgs, getKubeExecutionEnv, resolveClusterContext, KUBECTL_TIMEOUT_MS };

// R54: every execa call in this module carries a timeout so a wedged
// subprocess can never hang the CLI. KUBECTL_TIMEOUT_MS (30s) is the
// default; the two `kubectl wait --timeout=120s` calls get 150s so
// kubectl's own timeout fires first, and systemctl service-lifecycle
// calls get 120s because starting/stopping k3s can legitimately take
// over 30s on a slow host.
const KUBECTL_WAIT_TIMEOUT_MS = 150000;
const SERVICE_LIFECYCLE_TIMEOUT_MS = 120000;

// R44: pin the k3d node image so a cluster create does not float to
// whatever k3d's default is that day. Tag verified to exist on Docker
// Hub 2026-12-03 (rancher/k3s v1.32.3-k3s1).
export const K3D_NODE_IMAGE = 'rancher/k3s:v1.32.3-k3s1';

/**
 * List all k3d clusters
 */
export async function listK3dClusters() {
  try {
    const { stdout } = await execa('k3d', ['cluster', 'list', '-o', 'json'], { timeout: KUBECTL_TIMEOUT_MS });
    return JSON.parse(stdout || '[]');
  } catch (err) {
    // A broken/missing k3d must not be indistinguishable from "no
    // clusters": callers still get [] (their contract), but the failure
    // is on the record instead of being swallowed silently.
    logger.warn('CLUSTER', `'k3d cluster list' failed (${err.message}); treating as no clusters.`);
    return [];
  }
}

/**
 * Detect if k3s is active or available on the host
 * @returns {Promise<{ available: boolean, hasK3sBinary: boolean, hasK3sKubeconfig: boolean, serviceActive: boolean, kubectlK3sConnected: boolean }>}
 */
export async function detectK3sAvailability() {
  const hasK3sBinary = await commandExists('k3s');
  let hasK3sKubeconfig = false;
  try {
    hasK3sKubeconfig = fsSync.existsSync('/etc/rancher/k3s/k3s.yaml');
  } catch {
    hasK3sKubeconfig = false;
  }

  let serviceActive = false;
  if (hasK3sBinary) {
    try {
      const { stdout } = await execa('systemctl', ['is-active', 'k3s'], { timeout: KUBECTL_TIMEOUT_MS });
      serviceActive = stdout.trim() === 'active';
    } catch {
      serviceActive = false;
    }
  }

  let kubectlK3sConnected = false;
  try {
    // AB-16: probe the HOST k3s file explicitly — with a merged
    // kubeconfig the ambient current-context may be another cluster.
    const probeEnv = hasK3sKubeconfig
      ? { ...getKubeExecutionEnv(), KUBECONFIG: '/etc/rancher/k3s/k3s.yaml' }
      : getKubeExecutionEnv();
    const { stdout } = await execa('kubectl', ['get', 'nodes', '-o', 'json', '--request-timeout=2s'], {
      env: probeEnv,
      timeout: KUBECTL_TIMEOUT_MS
    });
    const parsed = JSON.parse(stdout || '{"items":[]}');
    kubectlK3sConnected = (parsed.items || []).some(n =>
      n.status?.nodeInfo?.kubeletVersion?.includes('+k3s')
    );
  } catch {
    kubectlK3sConnected = false;
  }

  return {
    available: hasK3sBinary || hasK3sKubeconfig || kubectlK3sConnected,
    hasK3sBinary,
    hasK3sKubeconfig,
    serviceActive,
    kubectlK3sConnected
  };
}

/**
 * List all k3s clusters detected on the host
 * @returns {Promise<Array<Object>>}
 */
export async function listK3sClusters() {
  const detection = await detectK3sAvailability();
  if (!detection.available) {
    return [];
  }

  const isRunning = detection.serviceActive || detection.kubectlK3sConnected;
  return [{
    name: process.env.VIGILANTE_CLUSTER_NAME || 'axonwall-k3s',
    provider: 'k3s',
    serversRunning: isRunning ? 1 : 0,
    serversCount: 1,
    agentsRunning: 0,
    agentsCount: 0
  }];
}

/**
 * Resolve the appropriate kubectl context for a cluster and provider
 * @param {string} [clusterName='axonwall-k3s']
 * @param {string} [provider=null] - 'k3s' | 'k3d' | null
 * @returns {Promise<string|null>}
 */
export async function resolveKubeContext(clusterName = 'axonwall-k3s', provider = null, kubeEnv = getKubeExecutionEnv()) {
  let contexts;
  try {
    const { stdout } = await execa('kubectl', ['config', 'get-contexts', '-o', 'name'], { env: kubeEnv, timeout: KUBECTL_TIMEOUT_MS });
    contexts = stdout.split('\n').map(c => c.trim()).filter(Boolean);
  } catch (err) {
    // M2: a failed context lookup must ERROR, never silently fall back
    // to 'default' (or 'k3d-<name>'). A bad KUBECONFIG used to resolve
    // to the ambient default context, so callers read another cluster's
    // resources with no error flag. Callers that need a degraded result
    // catch this themselves (web routes 500, TUI workflows set a fatal
    // error, MCP tools surface an SDK error); nothing here guesses.
    throw new Error(`Unable to resolve kubectl context for cluster '${clusterName}': ${err.message}`);
  }
  // E2/E3: no-match throws the same way. Previously a readable
  // kubeconfig with no matching context fell back to 'default' /
  // current-context (whatever cluster was ambient), and the k3d
  // branch returned 'k3d-<name>' without verifying it exists — so
  // createK3sCluster could use-context a guessed cluster and
  // getClusterInfo could probe/report a cluster that was never named.
  // Provider is a hard constraint; the only 'default' accepted is the
  // host k3s single-cluster kubeconfig (see pickClusterContext).
  const picked = pickClusterContext(contexts, clusterName, provider, kubeEnv);
  if (!picked) {
    throw new Error(
      `No kubectl context found for cluster '${clusterName}'` +
      `${provider ? ` (provider '${provider}')` : ''}. ` +
      `Available contexts: ${contexts.length ? contexts.join(', ') : '(none)'}. ` +
      'Refusing to fall back to the ambient current-context.'
    );
  }
  return picked;
}

/**
 * Synchronous fallback to get expected cluster context string
 * @param {string} [clusterName='axonwall-k3s']
 * @param {string} [provider='k3s']
 * @returns {string}
 */
export function getClusterContext(clusterName = 'axonwall-k3s', provider = null) {
  // E3: no silent k3s default — a caller that omits provider on a k3d
  // deployment used to get a k3s context name. This helper cannot
  // verify existence (sync); prefer resolveKubeContext /
  // getClusterContextArgs, which verify against kubeconfig and throw
  // on no-match. Retained only for callers that must format the
  // expected name for an explicitly known provider.
  if (provider === 'k3s') {
    return `k3s-${clusterName}`;
  }
  if (provider === 'k3d') {
    return `k3d-${clusterName}`;
  }
  throw new Error(`getClusterContext: provider must be explicitly 'k3s' or 'k3d' (got '${provider}'); use resolveKubeContext() to auto-detect from kubeconfig.`);
}

/**
 * Create or reuse a k3s Kubernetes cluster on host
 * @param {string} [clusterName='axonwall-k3s']
 * @param {Object} [options]
 */
export async function createK3sCluster(clusterName = 'axonwall-k3s', options = {}) {
  const { onLog = null, readyTimeoutMs = 60000 } = options;

  if (onLog) onLog(`[k3s] Initializing K3s cluster target '${clusterName}'...`);

  const detection = await detectK3sAvailability();

  // If systemd service exists and is inactive, start it
  if (detection.hasK3sBinary && !detection.serviceActive && !detection.kubectlK3sConnected) {
    if (onLog) onLog(`[k3s] Starting local k3s system service...`);
    try {
      await execa('systemctl', ['start', 'k3s'], { timeout: SERVICE_LIFECYCLE_TIMEOUT_MS });
      if (onLog) onLog(`[k3s] Started systemctl k3s service.`);
    } catch (startErr) {
      if (onLog) onLog(`[k3s] Notice: Could not start systemctl k3s (${startErr.message}).`);
    }
  }

  // AB-16: one kubeEnv for resolution AND execution; never mutate
  // process.env.KUBECONFIG (it leaked into unrelated operations).
  const kubeEnv = getKubeExecutionEnv();

  // Switch context if needed
  const targetContext = await resolveKubeContext(clusterName, 'k3s', kubeEnv);
  if (targetContext) {
    try {
      await execa('kubectl', ['config', 'use-context', targetContext], { env: kubeEnv, timeout: KUBECTL_TIMEOUT_MS });
      if (onLog) onLog(`[k3s] Using kubectl context '${targetContext}'.`);
    } catch {
      // Context switch fallback
    }
  }

  // Wait for all nodes to be ready. M1: a failed wait used to be logged
  // as a note and the function still returned 'ready'. The wait outcome
  // is a readiness signal now — 'ready' requires both the node wait and
  // the API-server probe to pass.
  let nodesReady = false;
  if (onLog) onLog(`[k3s] Waiting for Kubernetes nodes to reach Ready state...`);
  try {
    const ctxArgs = targetContext ? ['--context', targetContext] : [];
    await execa('kubectl', ['wait', '--for=condition=Ready', 'nodes', '--all', '--timeout=120s', ...ctxArgs], { env: kubeEnv, timeout: KUBECTL_WAIT_TIMEOUT_MS });
    nodesReady = true;
  } catch (err) {
    if (onLog) onLog(`[k3s] Note: Nodes status check returned: ${err.message}`);
  }

  // Ensure Kubernetes API server is fully warmed up and responsive.
  // Its boolean used to be discarded, so a dead API server still
  // reported 'ready'.
  const apiReady = await waitForApiServerReady(clusterName, readyTimeoutMs, onLog, 'k3s');

  if (!nodesReady || !apiReady) {
    const reasons = [];
    if (!nodesReady) reasons.push('nodes did not reach Ready state');
    if (!apiReady) reasons.push('API server did not become ready');
    const reason = reasons.join('; ');
    if (onLog) onLog(`[k3s] Cluster target '${clusterName}' is NOT ready: ${reason}.`);
    return {
      status: 'not_ready',
      provider: 'k3s',
      clusterName,
      servers: 1,
      agents: 0,
      reason
    };
  }

  if (onLog) onLog(`[k3s] ✔ K3s cluster target '${clusterName}' is ready for chart deployments.`);

  return {
    status: 'ready',
    provider: 'k3s',
    clusterName,
    servers: 1,
    agents: 0
  };
}

/**
 * Delete or clean up a k3s cluster target
 * @param {string} [clusterName='vigilante-dev']
 * @param {Object} [options]
 */
export async function deleteK3sCluster(clusterName = 'vigilante-dev', options = {}) {
  assertCliTarget(clusterName, 'cluster name');
  const { onLog = null, stopService = false } = options;

  if (onLog) onLog(`[k3s] Cleaning up K3s target '${clusterName}'...`);

  // Mirror deleteK3dCluster: a cluster that isn't there is not_found,
  // not deleted. listK3sClusters reports the host's single k3s cluster
  // (VIGILANTE_CLUSTER_NAME || 'axonwall-k3s') when k3s is available
  // and [] when it isn't, so a name that matches nothing on the host
  // is a ghost — the old code returned 'deleted' for it unconditionally,
  // and deleteInstance (plus the Ink down workflow) reported the
  // cluster destroyed when nothing had happened.
  const clusters = await listK3sClusters();
  const exists = clusters.some(c => c.name === clusterName);
  if (!exists) {
    if (onLog) onLog(`[k3s] No k3s cluster named '${clusterName}' found; nothing to delete.`);
    return {
      status: 'not_found',
      provider: 'k3s',
      clusterName
    };
  }

  // The cluster exists. Stopping the host-wide k3s service is the only
  // destructive act available, and it is opt-in (stopService) because
  // it kills the cluster for every instance on the host — no caller
  // passes it today. A failed stop throws, like deleteK3dCluster throws
  // when `k3d cluster delete` fails, so deleteInstance reports
  // clusterStatus 'error' and success false instead of a false 'deleted'.
  if (stopService) {
    await execa('systemctl', ['stop', 'k3s'], { timeout: SERVICE_LIFECYCLE_TIMEOUT_MS });
    if (onLog) onLog(`[k3s] Stopped k3s system service.`);
    return {
      status: 'deleted',
      provider: 'k3s',
      clusterName
    };
  }

  // Exists, but the caller did not ask to stop the shared service, so
  // nothing was destroyed. Report that honestly instead of 'deleted'.
  return {
    status: 'not_deleted',
    provider: 'k3s',
    clusterName
  };
}

/**
 * Unified cluster creator: supports both k3d and k3s
 * @param {string} [clusterName='vigilante-dev']
 * @param {Object} [options]
 * @param {string} [options.provider='k3d'] - 'k3d' | 'k3s'
 */
export async function createCluster(clusterName = 'axonwall-k3s', options = {}) {
  const provider = options.provider || 'k3s';
  if (provider === 'k3s') {
    return createK3sCluster(clusterName, options);
  }
  return createK3dCluster(clusterName, options);
}

/**
 * Unified cluster deleter: supports both k3s and k3d (defaults to k3s)
 * @param {string} [clusterName='axonwall-k3s']
 * @param {Object} [options]
 * @param {string} [options.provider='k3s'] - 'k3s' | 'k3d'
 */
export async function deleteCluster(clusterName = 'axonwall-k3s', options = {}) {
  const provider = options.provider || 'k3s';
  if (provider === 'k3s') {
    return deleteK3sCluster(clusterName, options);
  }
  return deleteK3dCluster(clusterName, options);
}

/**
 * Unified cluster lister: supports both k3d and k3s
 * @param {Object} [options]
 * @param {string} [options.provider] - 'k3d' | 'k3s' | 'all'
 */
export async function listClusters({ provider = null } = {}) {
  if (provider === 'k3s') {
    return listK3sClusters();
  }
  if (provider === 'k3d') {
    return listK3dClusters();
  }
  const [k3dList, k3sList] = await Promise.all([
    listK3dClusters(),
    listK3sClusters()
  ]);
  return [...k3dList, ...k3sList];
}

/**
 * Create or reuse a k3d Kubernetes cluster
 */
export async function createK3dCluster(clusterName = 'vigilante-dev', options = {}) {
  // The name is a positional k3d argument (and becomes a kubectl context
  // suffix): reject option-shaped or whitespace-bearing values.
  assertCliTarget(clusterName, 'cluster name');
  const {
    httpPort = 80,
    httpsPort = 443,
    agents = 1,
    servers = 1,
    onLog = null,
    readyTimeoutMs = 60000
  } = options;

  for (const [label, port] of [['httpPort', httpPort], ['httpsPort', httpsPort]]) {
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error(`Invalid ${label} '${port}': expected an integer TCP port (1-65535).`);
    }
  }

  // R54: servers/agents were passed via String() with no validation —
  // a non-integer (NaN, 1.5, '3;evil') reached k3d verbatim.
  if (!Number.isInteger(servers) || servers < 1 || servers > 10) {
    throw new Error(`Invalid servers '${servers}': expected an integer server count (1-10).`);
  }
  if (!Number.isInteger(agents) || agents < 0 || agents > 10) {
    throw new Error(`Invalid agents '${agents}': expected an integer agent count (0-10).`);
  }

  const clusters = await listK3dClusters();
  const existingCluster = clusters.find(c => c.name === clusterName);

  if (existingCluster) {
    if (onLog) onLog(`Cluster '${clusterName}' already exists.`);
    if ((options.httpPort !== undefined || options.httpsPort !== undefined) && onLog) {
      onLog(`Note: requested port bindings (${httpPort}->80, ${httpsPort}->443) are NOT re-applied to an existing cluster; it keeps its original bindings. Delete and recreate the cluster to change them.`);
    }
    
    // Check if stopped and start if needed
    if (existingCluster.serversRunning === 0) {
      if (onLog) onLog(`Starting existing stopped cluster '${clusterName}'...`);
      await execa('k3d', ['cluster', 'start', clusterName], { timeout: KUBECTL_TIMEOUT_MS });
    }

    // Ensure kubectl context is pointing to this cluster (same
    // kubeEnv resolution/execution would use — AB-16).
    try {
      await execa('kubectl', ['config', 'use-context', `k3d-${clusterName}`], { env: getKubeExecutionEnv(), timeout: KUBECTL_TIMEOUT_MS });
    } catch {
      // Ignore if context name differs
    }

    return {
      status: 'exists',
      provider: 'k3d',
      clusterName,
      servers: existingCluster.serversCount,
      agents: existingCluster.agentsCount
    };
  }

  if (onLog) onLog(`Provisioning new k3d cluster '${clusterName}' with Ingress port bindings (${httpPort}->80, ${httpsPort}->443)...`);

  const k3dArgs = [
    'cluster', 'create', clusterName,
    '--image', K3D_NODE_IMAGE,
    '--servers', String(servers),
    '--agents', String(agents),
    '-p', `${httpPort}:80@loadbalancer`,
    '-p', `${httpsPort}:443@loadbalancer`,
    '--wait'
  ];

  await execStream('k3d', k3dArgs, { onLog });

  // Set kubectl context
  try {
    await execa('kubectl', ['config', 'use-context', `k3d-${clusterName}`], { env: getKubeExecutionEnv(), timeout: KUBECTL_TIMEOUT_MS });
  } catch {
    // context switch fallback
  }

  // Wait for all nodes to be ready. M1: a failed wait used to be
  // swallowed and the function still returned 'created', and the
  // API-server probe's boolean was discarded. 'created' requires both
  // to pass; otherwise the cluster exists but is not ready, and the
  // caller is told so instead of being handed a ready cluster.
  let nodesReady = false;
  if (onLog) onLog('Waiting for Kubernetes nodes to reach Ready state...');
  try {
    await execa('kubectl', ['--context', `k3d-${clusterName}`, 'wait', '--for=condition=Ready', 'nodes', '--all', '--timeout=120s'], { env: getKubeExecutionEnv(), timeout: KUBECTL_WAIT_TIMEOUT_MS });
    nodesReady = true;
  } catch (err) {
    if (onLog) onLog(`Note: Nodes status check returned: ${err.message}`);
  }

  // Ensure Kubernetes API server is fully warmed up and responsive
  const apiReady = await waitForApiServerReady(clusterName, readyTimeoutMs, onLog, 'k3d');

  if (!nodesReady || !apiReady) {
    const reasons = [];
    if (!nodesReady) reasons.push('nodes did not reach Ready state');
    if (!apiReady) reasons.push('API server did not become ready');
    const reason = reasons.join('; ');
    if (onLog) onLog(`Cluster '${clusterName}' was created but is NOT ready: ${reason}.`);
    return {
      status: 'not_ready',
      provider: 'k3d',
      clusterName,
      servers,
      agents,
      reason
    };
  }

  return {
    status: 'created',
    provider: 'k3d',
    clusterName,
    servers,
    agents
  };
}

/**
 * Delete a k3d cluster
 */
export async function deleteK3dCluster(clusterName = 'vigilante-dev', options = {}) {
  assertCliTarget(clusterName, 'cluster name');
  const { onLog = null } = options;
  const clusters = await listK3dClusters();
  const exists = clusters.some(c => c.name === clusterName);

  if (!exists) {
    return {
      status: 'not_found',
      provider: 'k3d',
      clusterName
    };
  }

  if (onLog) onLog(`Deleting k3d cluster '${clusterName}'...`);
  await execa('k3d', ['cluster', 'delete', clusterName], { timeout: KUBECTL_TIMEOUT_MS });

  return {
    status: 'deleted',
    provider: 'k3d',
    clusterName
  };
}

/**
 * Get detailed cluster info and health across k3d and k3s
 * @param {string} [clusterName='vigilante-dev']
 * @param {string} [provider=null] - 'k3d' | 'k3s' | null
 */
export async function getClusterInfo(clusterName = 'vigilante-dev', provider = null) {
  // M2: context resolution failure is a status fact, not a reason to
  // guess a context — and not a reason to throw out of a status query.
  // A status query reports the world; when kubectl cannot even tell us
  // which cluster this is, the honest report is exists:false with the
  // reason recorded, never a fabricated running cluster and never a
  // probe against the ambient context. (Data queries — getPodsWide and
  // friends — throw instead; see pods.js.)
  let targetContext;
  try {
    targetContext = await resolveKubeContext(clusterName, provider, getKubeExecutionEnv());
  } catch (err) {
    return {
      exists: false,
      provider: provider || 'unknown',
      clusterName,
      serversRunning: 0,
      serversCount: 0,
      agentsRunning: 0,
      agentsCount: 0,
      nodes: [],
      kubectlConnected: false,
      error: err.message
    };
  }
  const isK3s = provider === 'k3s' || targetContext.startsWith('k3s-') || targetContext === 'k3s' || targetContext === 'default';

  if (isK3s) {
    const k3sClusters = await listK3sClusters();
    const cluster = k3sClusters.find(c => c.name === clusterName || c.name === 'k3s-default');

    // M3: the old code fell back to a fabricated {serversRunning: 1,
    // serversCount: 1} when no k3s cluster matched, and returned
    // exists: true unconditionally — a host with no k3s at all reported
    // a running cluster. No match means no cluster by that name: mirror
    // the k3d branch and say so, without probing nodes for a cluster
    // that does not exist.
    if (!cluster) {
      return {
        exists: false,
        provider: 'k3s',
        clusterName,
        serversRunning: 0,
        serversCount: 0,
        agentsRunning: 0,
        agentsCount: 0,
        nodes: [],
        kubectlConnected: false
      };
    }

    let nodes = [];
    let kubectlConnected = false;

    try {
      const ctxArgs = ['--context', targetContext];
      const { stdout } = await execa('kubectl', [
        'get', 'nodes',
        ...ctxArgs,
        '--request-timeout=3s',
        '-o', 'json'
      ], { env: getKubeExecutionEnv(), timeout: KUBECTL_TIMEOUT_MS });
      const parsed = JSON.parse(stdout);
      nodes = parsed.items?.map(node => ({
        name: node.metadata.name,
        status: node.status.conditions?.find(c => c.type === 'Ready')?.status === 'True' ? 'Ready' : 'NotReady',
        roles: Object.keys(node.metadata.labels || {})
          .filter(l => l.startsWith('node-role.kubernetes.io/'))
          .map(l => l.replace('node-role.kubernetes.io/', '')),
        kubeletVersion: node.status.nodeInfo?.kubeletVersion
      })) || [];
      kubectlConnected = true;
    } catch {
      kubectlConnected = false;
    }

    return {
      exists: true,
      provider: 'k3s',
      clusterName,
      serversRunning: cluster.serversRunning,
      serversCount: cluster.serversCount,
      agentsRunning: cluster.agentsRunning,
      agentsCount: cluster.agentsCount,
      nodes,
      kubectlConnected
    };
  }

  const clusters = await listK3dClusters();
  const cluster = clusters.find(c => c.name === clusterName);

  if (!cluster) {
    return {
      exists: false,
      provider: 'k3d',
      clusterName,
      serversRunning: 0,
      serversCount: 0,
      agentsRunning: 0,
      agentsCount: 0,
      nodes: [],
      kubectlConnected: false
    };
  }

  let nodes = [];
  let kubectlConnected = false;

  if (cluster.serversRunning > 0) {
    try {
      const ctxArgs = ['--context', targetContext];
      const { stdout } = await execa('kubectl', [
        'get', 'nodes',
        ...ctxArgs,
        '--request-timeout=3s',
        '-o', 'json'
      ], { env: getKubeExecutionEnv(), timeout: KUBECTL_TIMEOUT_MS });
      const parsed = JSON.parse(stdout);
      nodes = parsed.items?.map(node => ({
        name: node.metadata.name,
        status: node.status.conditions?.find(c => c.type === 'Ready')?.status === 'True' ? 'Ready' : 'NotReady',
        roles: Object.keys(node.metadata.labels || {})
          .filter(l => l.startsWith('node-role.kubernetes.io/'))
          .map(l => l.replace('node-role.kubernetes.io/', '')),
        kubeletVersion: node.status.nodeInfo?.kubeletVersion
      })) || [];
      kubectlConnected = true;
    } catch {
      kubectlConnected = false;
    }
  }

  return {
    exists: true,
    provider: 'k3d',
    clusterName,
    serversRunning: cluster.serversRunning,
    serversCount: cluster.serversCount,
    agentsRunning: cluster.agentsRunning,
    agentsCount: cluster.agentsCount,
    nodes,
    kubectlConnected
  };
}

