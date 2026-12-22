import { execa } from 'execa';
import { spawnSync } from 'node:child_process';
import fsSync from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { logger } from '../utils/logger.js';
import { runInteractiveTerminal } from '../utils/terminal-runner.js';
import { sanitizePathComponent } from './config.js';
import { resolveKubeContext, KUBECTL_TIMEOUT_MS } from './cluster.js';
import { getKubeExecutionEnv, pickClusterContext } from './k8s.js';

/**
 * Format age from ISO timestamp into concise human string (e.g. 12s, 4m, 2h, 5d)
 * @param {string} timestamp
 * @returns {string}
 */
export function formatAge(timestamp) {
  if (!timestamp) return '<unknown>';
  const diffMs = Date.now() - new Date(timestamp).getTime();
  if (isNaN(diffMs) || diffMs < 0) return '0s';

  const seconds = Math.floor(diffMs / 1000);
  if (seconds < 60) return `${seconds}s`;

  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m`;

  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h`;

  const days = Math.floor(hours / 24);
  return `${days}d`;
}

/**
 * Compute human pod status identical to `kubectl get pods`
 * @param {Object} pod
 * @returns {string}
 */
export function computePodStatus(pod) {
  if (pod.metadata?.deletionTimestamp) {
    return 'Terminating';
  }

  // 1. Check init container statuses
  const initStatuses = pod.status?.initContainerStatuses || [];
  for (let i = 0; i < initStatuses.length; i++) {
    const cs = initStatuses[i];
    if (cs.state?.terminated) {
      if (cs.state.terminated.exitCode === 0 || cs.state.terminated.reason === 'Completed') {
        continue;
      }
      return cs.state.terminated.reason ? `Init:${cs.state.terminated.reason}` : `Init:ExitCode:${cs.state.terminated.exitCode}`;
    }
    if (cs.state?.waiting && cs.state.waiting.reason && cs.state.waiting.reason !== 'PodInitializing') {
      return `Init:${cs.state.waiting.reason}`;
    }
    if (cs.state?.running) {
      return `Init:${i}/${initStatuses.length}`;
    }
  }

  // 2. Check regular container statuses
  const containerStatuses = pod.status?.containerStatuses || [];
  let hasRunning = false;
  let hasWaiting = null;
  let hasTerminated = null;

  for (const cs of containerStatuses) {
    if (cs.state?.waiting?.reason) {
      hasWaiting = cs.state.waiting.reason;
    } else if (cs.state?.terminated?.reason) {
      hasTerminated = cs.state.terminated.reason;
    } else if (cs.state?.running) {
      hasRunning = true;
    }
  }

  if (hasWaiting) {
    return hasWaiting;
  }

  if (pod.status?.phase === 'Succeeded') {
    return 'Completed';
  }

  if (hasTerminated && !hasRunning) {
    return hasTerminated;
  }

  return pod.status?.phase || 'Unknown';
}

/**
 * Query all pods with detailed information matching `kubectl get pods -A -o wide`
 * @param {Object} options
 * @param {string} [options.clusterName]
 * @param {string} [options.namespace]
 * @param {string|null} [options.provider]
 * @param {NodeJS.ProcessEnv} [options.kubeEnv]
 * @returns {Promise<Array<Object>>}
 * @throws {Error} When the kubectl query fails. A failed query is not an
 * empty cluster: callers must distinguish the throw from a genuinely
 * empty (zero-pod) result instead of treating [] as "no pods".
 */
export async function getPodsWide({ clusterName = 'vigilante-dev', namespace = null, provider = null, kubeEnv = getKubeExecutionEnv() } = {}) {
  const args = ['get', 'pods'];
  if (namespace && namespace !== 'all') {
    args.push('-n', namespace);
  } else {
    args.push('-A');
  }

  args.push('--request-timeout=4s', '-o', 'json');

  try {
    // Context resolution is part of the query: a failure to resolve the
    // cluster context is a query failure, not a reason to silently
    // report zero pods (and not a reason to query the ambient context).
    // E5: never query ambient. resolveKubeContext throws on no-match;
    // a missing clusterName is an error, not an ambient query.
    if (!clusterName) throw new Error('getPodsWide: clusterName is required — refusing ambient-context query.');
    args.push('--context', await resolveKubeContext(clusterName, provider, kubeEnv));

    const { stdout } = await execa('kubectl', args, { env: kubeEnv, timeout: KUBECTL_TIMEOUT_MS });
    const parsed = JSON.parse(stdout || '{"items":[]}');
    const items = parsed.items || [];

    return items.map((pod) => {
      const totalContainers = pod.spec?.containers?.length || 0;
      const readyContainers = (pod.status?.containerStatuses || []).filter(c => c.ready).length;
      const readyStr = `${readyContainers}/${totalContainers}`;

      const totalRestarts = (pod.status?.containerStatuses || []).reduce(
        (sum, c) => sum + (c.restartCount || 0),
        0
      );

      const status = computePodStatus(pod);
      const age = formatAge(pod.metadata?.creationTimestamp);
      const ip = pod.status?.podIP || '<none>';
      const node = pod.spec?.nodeName || '<none>';
      const nominatedNode = pod.status?.nominatedNodeName || '<none>';
      const readinessGates = (pod.spec?.readinessGates?.length || 0) > 0 ? String(pod.spec.readinessGates.length) : '<none>';

      return {
        namespace: pod.metadata?.namespace || 'default',
        name: pod.metadata?.name || 'unknown',
        ready: readyStr,
        readyCount: readyContainers,
        totalCount: totalContainers,
        status,
        restarts: totalRestarts,
        age,
        ip,
        node,
        nominatedNode,
        readinessGates,
        creationTimestamp: pod.metadata?.creationTimestamp
      };
    });
  } catch (err) {
    logger.debug('PODS:GET', `kubectl get pods query failed: ${err.message}`);
    throw new Error(`kubectl get pods query failed: ${err.message}`);
  }
}

/**
 * Deep compare two pod arrays to avoid redundant state updates and UI re-renders
 * @param {Array<Object>} a
 * @param {Array<Object>} b
 * @returns {boolean}
 */
export function arePodsEqual(a, b) {
  if (a === b) return true;
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    const p1 = a[i];
    const p2 = b[i];
    if (
      p1.namespace !== p2.namespace ||
      p1.name !== p2.name ||
      p1.ready !== p2.ready ||
      p1.status !== p2.status ||
      p1.restarts !== p2.restarts ||
      p1.age !== p2.age ||
      p1.ip !== p2.ip ||
      p1.node !== p2.node
    ) {
      return false;
    }
  }
  return true;
}

/**
 * Set up a live poller for pods matching `kubectl get pods -A -o wide`
 * @param {Object} options
 * @param {string} [options.clusterName]
 * @param {string} [options.namespace]
 * @param {number} [options.intervalMs]
 * @param {Function} options.onUpdate
 * @param {Function} [options.onError]
 * @returns {Function} stop polling function
 */
export function watchPodsWide({
  clusterName = 'vigilante-dev',
  namespace = null,
  intervalMs = 2000,
  onUpdate,
  onError = null
}) {
  let active = true;
  let timerId = null;
  let lastPods = null;

  async function poll() {
    if (!active) return;
    let pods;
    try {
      pods = await getPodsWide({ clusterName, namespace });
    } catch (err) {
      // Cluster/query errors reach onError. Previously unreachable: the
      // old getPodsWide never threw, so this branch only ever saw
      // onUpdate throws, misreported as poll errors.
      if (active && onError) {
        onError(err);
      }
      if (active) {
        timerId = setTimeout(poll, intervalMs);
      }
      return;
    }
    if (active && onUpdate) {
      if (!lastPods || !arePodsEqual(lastPods, pods)) {
        lastPods = pods;
        try {
          onUpdate(pods);
        } catch (err) {
          // A throwing onUpdate callback is the caller's bug, not a poll
          // error: log it, do not report it via onError, keep polling.
          logger.warn('PODS:WATCH', `onUpdate callback threw: ${err.message}`);
        }
      }
    }
    if (active) {
      timerId = setTimeout(poll, intervalMs);
    }
  }

  // Initial fetch immediately
  poll();

  return () => {
    active = false;
    if (timerId) {
      clearTimeout(timerId);
      timerId = null;
    }
  };
}

/**
 * Open text content in the system pager ($PAGER or less -R) and wait for user to exit
 * @param {string} content
 * @param {string} filenameHint
 */
export function openInSystemPager(content, filenameHint = 'output.txt') {
  if (!content) return;
  const pager = process.env.PAGER || 'less -R';
  const tmpFile = path.join(os.tmpdir(), `vigilante-${Date.now()}-${sanitizePathComponent(filenameHint)}`);

  try {
    fsSync.writeFileSync(tmpFile, content, 'utf8');
  } catch (err) {
    logger.warn('PODS:PAGER', `Could not write temporary file: ${err.message}`);
    return;
  }

  runInteractiveTerminal(() => {
    try {
      const parts = pager.trim().split(/\s+/);
      const bin = parts[0];
      const args = [...parts.slice(1), tmpFile];
      spawnSync(bin, args, {
        stdio: 'inherit'
      });
    } catch (err) {
      logger.error('PODS:PAGER', `Failed to open pager: ${err.message}`, err);
    }
  });

  try {
    fsSync.unlinkSync(tmpFile);
  } catch {
    // Ignore cleanup error
  }
}

/**
 * Programmatically fetch logs for a pod
 * @param {Object} options
 * @param {string} [options.clusterName]
 * @param {string} [options.namespace]
 * @param {string} options.podName
 * @param {string} [options.container]
 * @param {number} [options.tailLines]
 * @returns {Promise<string>}
 */
export async function getPodLogs({ clusterName = 'vigilante-dev', namespace = 'default', podName, container = null, tailLines = 100, provider = null, kubeEnv = getKubeExecutionEnv() } = {}) {
  if (!podName) return 'No pod specified';
  const args = ['logs', podName, '-n', namespace, `--tail=${tailLines}`];
  if (container) {
    args.push('-c', container);
  }
  try {
    if (!clusterName) throw new Error('clusterName is required — refusing ambient-context query.');
    args.push('--context', await resolveKubeContext(clusterName, provider, kubeEnv));
    const { stdout } = await execa('kubectl', args, { env: kubeEnv, timeout: KUBECTL_TIMEOUT_MS });
    return stdout || '(No logs returned)';
  } catch (err) {
    return `Error retrieving logs for ${namespace}/${podName}: ${err.message}`;
  }
}

/**
 * Programmatically describe a pod
 * @param {Object} options
 * @param {string} [options.clusterName]
 * @param {string} [options.namespace]
 * @param {string} options.podName
 * @returns {Promise<string>}
 */
export async function describePod({ clusterName = 'vigilante-dev', namespace = 'default', podName, provider = null, kubeEnv = getKubeExecutionEnv() } = {}) {
  if (!podName) return 'No pod specified';
  const args = ['describe', 'pod', podName, '-n', namespace];
  try {
    if (!clusterName) throw new Error('clusterName is required — refusing ambient-context query.');
    args.push('--context', await resolveKubeContext(clusterName, provider, kubeEnv));
    const { stdout } = await execa('kubectl', args, { env: kubeEnv, timeout: KUBECTL_TIMEOUT_MS });
    return stdout || '(No describe output returned)';
  } catch (err) {
    return `Error describing ${namespace}/${podName}: ${err.message}`;
  }
}

function resolveSyncContext(clusterName, provider = null) {
  // E5 sync twin: previously returned [] (ambient) on no-match, on
  // exception, and on kubectl failure (spawnSync error/status never
  // checked, so empty stdout read as an empty context list).
  // Interactive describe/logs/shell now fail closed instead.
  if (!clusterName) {
    throw new Error('clusterName is required — refusing ambient-context kubectl.');
  }
  const kubeEnv = getKubeExecutionEnv();
  const res = spawnSync('kubectl', ['config', 'get-contexts', '-o', 'name'], {
    encoding: 'utf8',
    env: kubeEnv,
    timeout: KUBECTL_TIMEOUT_MS
  });
  if (res.error || res.status !== 0) {
    throw new Error(
      `Unable to resolve kubectl context for cluster '${clusterName}': ` +
      `${res.error?.message || (res.stderr || '').trim() || `kubectl exited ${res.status}`}`
    );
  }
  const contexts = (res.stdout || '').split('\n').map(c => c.trim()).filter(Boolean);
  const picked = pickClusterContext(contexts, clusterName, provider, kubeEnv);
  if (!picked) {
    throw new Error(
      `No kubectl context found for cluster '${clusterName}'` +
      `${provider ? ` (provider '${provider}')` : ''}. ` +
      `Available contexts: ${contexts.length ? contexts.join(', ') : '(none)'}. ` +
      'Refusing to fall back to the ambient current-context.'
    );
  }
  return { ctxArgs: ['--context', picked], kubeEnv };
}

/**
 * Interactively describe a pod with the system pager
 * @param {Object} options
 * @param {string} [options.clusterName]
 * @param {string} options.namespace
 * @param {string} options.podName
 */
export function describePodInteractive({ clusterName = 'vigilante-dev', namespace, podName, provider = null }) {
  if (!podName || !namespace) return;
  logger.info('PODS:DESCRIBE', `Running kubectl describe pod ${podName} -n ${namespace}`);
  let output = '';
  try {
    const { ctxArgs, kubeEnv } = resolveSyncContext(clusterName, provider);
    const res = spawnSync('kubectl', [
      'describe',
      'pod',
      podName,
      '-n',
      namespace,
      ...ctxArgs
    ], { encoding: 'utf8', env: kubeEnv });
    output = res.stdout || res.stderr || 'No describe output available.';
  } catch (err) {
    output = `Failed to execute kubectl describe: ${err.message}`;
  }
  openInSystemPager(output, `describe-${namespace}-${podName}.txt`);
}

/**
 * Interactively view pod logs in the system pager
 * @param {Object} options
 * @param {string} [options.clusterName]
 * @param {string} options.namespace
 * @param {string} options.podName
 */
export function viewPodLogsInteractive({ clusterName = 'vigilante-dev', namespace, podName, provider = null }) {
  if (!podName || !namespace) return;
  logger.info('PODS:LOGS', `Viewing kubectl logs for ${podName} -n ${namespace}`);
  let output = '';
  try {
    const { ctxArgs, kubeEnv } = resolveSyncContext(clusterName, provider);
    const res = spawnSync('kubectl', [
      'logs',
      '--tail=5000',
      podName,
      '-n',
      namespace,
      ...ctxArgs,
      '--all-containers=true'
    ], { encoding: 'utf8', env: kubeEnv });
    output = res.stdout || res.stderr || 'No logs available for this pod.';
  } catch (err) {
    output = `Failed to retrieve logs: ${err.message}`;
  }
  openInSystemPager(output, `logs-${namespace}-${podName}.log`);
}

/**
 * Alias for viewPodLogsInteractive
 */
export const streamPodLogsInteractive = viewPodLogsInteractive;

/**
 * Interactively open a shell into a pod
 * @param {Object} options
 * @param {string} [options.clusterName]
 * @param {string} options.namespace
 * @param {string} options.podName
 */
export function openPodShellInteractive({ clusterName = 'vigilante-dev', namespace, podName, provider = null }) {
  if (!podName || !namespace) return;
  logger.info('PODS:SHELL', `Opening shell into pod ${podName} -n ${namespace}`);
  let ctxArgs;
  let kubeEnv;
  try {
    ({ ctxArgs, kubeEnv } = resolveSyncContext(clusterName, provider));
  } catch (err) {
    logger.error('PODS:SHELL', err.message);
    console.error(err.message);
    return;
  }
  runInteractiveTerminal(() => {
    console.log(`\x1b[1;32m=== Connecting interactive shell to pod: ${namespace}/${podName} (Type 'exit' to return to Vigilante) ===\x1b[0m\n`);
    spawnSync('kubectl', [
      'exec',
      '-it',
      podName,
      '-n',
      namespace,
      ...ctxArgs,
      '--',
      '/bin/sh',
      '-c',
      'command -v bash >/dev/null 2>&1 && exec bash || exec sh'
    ], { stdio: 'inherit', env: kubeEnv });
  });
}
