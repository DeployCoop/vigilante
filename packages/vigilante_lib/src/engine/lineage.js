/**
 * Kernel-Native eBPF Lineage & Process Tree Engine
 * Reconstructs hierarchical parent-child process ancestry from runtime syscall telemetry.
 * Detects shell breakouts, LOLBin egress fetching, and container escapes.
 */

import { logger } from '../utils/logger.js';

/**
 * Build hierarchical process tree from a sequence of process/syscall events
 * @param {Array<Object>} rawEvents List of events with { pid, ppid, comm, exe, args, containerId, podName }
 * @returns {Object} Tree structure with root processes and child nodes
 */
export function buildProcessLineageTree(rawEvents = []) {
  const nodes = new Map();

  // Node identity is pid + container + start time (when present): a
  // reused PID in another container, or later in time, is a different
  // process and must not merge into the earlier node. Missing identity
  // fields stay 'unknown'/null — never fabricated root/default values.
  const startTimeOf = (ev) => ev.startTime ?? ev.starttime ?? ev.start_time ?? null;
  const keyOf = (ev, idx) => {
    const pid = ev.pid ?? `unknown-${idx}`;
    const container = ev.containerId || ev.container || 'unknown';
    const start = startTimeOf(ev);
    return `${container}|${pid}|${start ?? ''}`;
  };

  rawEvents.forEach((ev, idx) => {
    const key = keyOf(ev, idx);
    if (!nodes.has(key)) {
      nodes.set(key, {
        key,
        pid: ev.pid ?? null,
        ppid: ev.ppid ?? null,
        parentKey: null,
        comm: ev.comm || ev.exe || 'unknown',
        exe: ev.exe || ev.comm || '',
        args: ev.args || [],
        user: ev.user || 'unknown',
        podName: ev.podName || ev.pod || 'unknown',
        containerId: ev.containerId || ev.container || 'unknown',
        startTime: startTimeOf(ev),
        timestamp: ev.timestamp || null,
        inCycle: false,
        children: [],
        anomalies: []
      });
    } else {
      const node = nodes.get(key);
      if (ev.args && ev.args.length > 0) node.args = ev.args;
      if (ev.comm) node.comm = ev.comm;
      if (ev.exe) node.exe = ev.exe;
      if (ev.user) node.user = ev.user;
      if (ev.podName || ev.pod) node.podName = ev.podName || ev.pod;
    }
  });

  // Parent lookup by (container, pid); with PID reuse, prefer the
  // candidate that started latest but not after the child.
  const byContainerPid = new Map();
  for (const node of nodes.values()) {
    if (node.pid === null) continue;
    const k = `${node.containerId}|${node.pid}`;
    if (!byContainerPid.has(k)) byContainerPid.set(k, []);
    byContainerPid.get(k).push(node);
  }
  const resolveParent = (node) => {
    if (node.ppid === null || node.ppid === 0 || node.ppid === node.pid) return null;
    const candidates = (byContainerPid.get(`${node.containerId}|${node.ppid}`) || [])
      .filter(c => c.key !== node.key);
    if (candidates.length === 0) return null;
    if (candidates.length === 1) return candidates[0];
    const childStart = node.startTime !== null ? Number(node.startTime) : NaN;
    const timed = candidates
      .map(c => ({ c, t: c.startTime !== null ? Number(c.startTime) : NaN }))
      .filter(x => Number.isFinite(x.t));
    if (Number.isFinite(childStart) && timed.length > 0) {
      const eligible = timed.filter(x => x.t <= childStart).sort((a, b) => b.t - a.t);
      return eligible.length > 0 ? eligible[0].c : null;
    }
    return candidates[0];
  };

  for (const node of nodes.values()) {
    const parent = resolveParent(node);
    node.parentKey = parent ? parent.key : null;
    if (parent && !parent.children.some(c => c.key === node.key)) {
      parent.children.push(node);
    }
  }

  // Cycle detection over parent pointers (A ppid=B, B ppid=A, ...).
  // Cycle members are flagged and surfaced as roots (one representative
  // per cycle) instead of silently vanishing from the tree.
  const cycles = [];
  const state = new Map(); // key -> 1 visiting | 2 done
  for (const start of nodes.values()) {
    if (state.get(start.key) === 2) continue;
    const chain = [];
    let cur = start;
    while (cur && state.get(cur.key) !== 2) {
      if (state.get(cur.key) === 1) {
        const idx = chain.findIndex(n => n.key === cur.key);
        if (idx >= 0) {
          const members = chain.slice(idx);
          if (!members.every(m => m.inCycle)) {
            members.forEach(m => { m.inCycle = true; });
            cycles.push(members.map(m => m.key));
          }
        }
        break;
      }
      state.set(cur.key, 1);
      chain.push(cur);
      cur = cur.parentKey ? nodes.get(cur.parentKey) : null;
    }
    chain.forEach(n => state.set(n.key, 2));
  }

  const rootNodes = [];
  for (const node of nodes.values()) {
    if (!node.parentKey) rootNodes.push(node);
  }
  for (const cycle of cycles) {
    const rep = nodes.get(cycle[0]);
    if (rep && !rootNodes.includes(rep)) rootNodes.push(rep);
  }

  return {
    totalProcesses: nodes.size,
    rootCount: rootNodes.length,
    roots: rootNodes,
    nodeMap: nodes,
    cycles,
    cycleCount: cycles.length,
    hasCycles: cycles.length > 0
  };
}

/**
 * Detect anomalous process executions and container breakout indicators
 * @param {Object} lineageTree Tree generated by buildProcessLineageTree
 * @returns {Array<Object>} Detected anomalies
 */
export function detectAnomalousProcessLineage(lineageTree) {
  const anomalies = [];
  const nodes = lineageTree.nodeMap ? Array.from(lineageTree.nodeMap.values()) : [];

  const SUSPICIOUS_DAEMON_PARENTS = ['nginx', 'httpd', 'apache2', 'node', 'python', 'java', 'redis-server', 'postgres', 'mysqld', 'envoy'];
  const INTERACTIVE_SHELLS = ['sh', 'bash', 'zsh', 'dash', 'csh', 'ksh'];
  const LOLBINS = ['curl', 'wget', 'nc', 'ncat', 'netcat', 'socat', 'whoami', 'id', 'uname'];

  for (const node of nodes) {
    if (node.inCycle) {
      anomalies.push({
        type: 'PARENT_CYCLE',
        severity: 'HIGH',
        mitreTechnique: null,
        mitreName: null,
        message: `Process '${node.comm}' (PID ${node.pid}) is part of a parent-pointer cycle; ancestry is unreliable`,
        pid: node.pid,
        ppid: node.ppid,
        args: Array.isArray(node.args) ? node.args.join(' ') : String(node.args || ''),
        podName: node.podName
      });
      if (!node.anomalies.includes('PARENT_CYCLE')) node.anomalies.push('PARENT_CYCLE');
    }
    const parent = node.parentKey ? lineageTree.nodeMap.get(node.parentKey) : null;
    const parentComm = parent ? pathBasename(parent.comm).toLowerCase() : '';
    const nodeComm = pathBasename(node.comm).toLowerCase();
    const argsStr = Array.isArray(node.args) ? node.args.join(' ') : String(node.args || '');

    // Pattern 1: Daemon or Web Server spawning interactive shell (Reverse shell / RCE)
    if (SUSPICIOUS_DAEMON_PARENTS.includes(parentComm) && INTERACTIVE_SHELLS.includes(nodeComm)) {
      anomalies.push({
        type: 'WEB_SERVER_SHELL_SPAWNED',
        severity: 'CRITICAL',
        mitreTechnique: 'T1059.004',
        mitreName: 'Command and Scripting Interpreter: Unix Shell',
        message: `Web/App daemon '${parent.comm}' (PID ${parent.pid}) spawned interactive shell '${node.comm}' (PID ${node.pid})`,
        pid: node.pid,
        ppid: node.ppid,
        args: argsStr,
        podName: node.podName
      });
      node.anomalies.push('WEB_SERVER_SHELL_SPAWNED');
    }

    // Pattern 2: Shell spawning network recon/fetching LOLBins
    if (INTERACTIVE_SHELLS.includes(parentComm) && LOLBINS.includes(nodeComm)) {
      anomalies.push({
        type: 'LOLBIN_NETWORK_FETCH',
        severity: 'HIGH',
        mitreTechnique: 'T1105',
        mitreName: 'Ingress Tool Transfer',
        message: `Shell '${parent.comm}' spawned network tool '${node.comm}' with args: '${argsStr}'`,
        pid: node.pid,
        ppid: node.ppid,
        args: argsStr,
        podName: node.podName
      });
      node.anomalies.push('LOLBIN_NETWORK_FETCH');
    }

    // Pattern 3: Container escape / sensitive socket access
    if (argsStr.includes('docker.sock') || argsStr.includes('containerd.sock') || argsStr.includes('/proc/sys/kernel/core_pattern')) {
      anomalies.push({
        type: 'CONTAINER_ESCAPE_ATTEMPT',
        severity: 'CRITICAL',
        mitreTechnique: 'T1611',
        mitreName: 'Escape to Host',
        message: `Process '${node.comm}' accessed host socket or kernel control parameter`,
        pid: node.pid,
        ppid: node.ppid,
        args: argsStr,
        podName: node.podName
      });
      node.anomalies.push('CONTAINER_ESCAPE_ATTEMPT');
    }
  }

  return anomalies;
}

/**
 * Render ASCII process hierarchy tree
 * @param {Object} node Root node
 * @param {string} [prefix='']
 * @returns {string} Formatted tree
 */
export function renderAsciiProcessTree(node, prefix = '', _seen = new Set()) {
  const isAnomalous = node.anomalies && node.anomalies.length > 0;
  const badge = isAnomalous ? '🚨 [ANOMALY]' : '🟢';
  const cycleTag = node.inCycle ? ' [PARENT CYCLE]' : '';
  const args = node.args && node.args.length > 0 ? ` (${Array.isArray(node.args) ? node.args.join(' ') : node.args})` : '';

  let out = `${prefix}${badge} [PID ${node.pid}] ${node.comm}${args}${cycleTag}\n`;

  const seenKey = node.key || node.pid;
  if (_seen.has(seenKey)) {
    return out + `${prefix}    └── (cycle: already shown above)\n`;
  }
  _seen.add(seenKey);

  if (node.children && node.children.length > 0) {
    for (let i = 0; i < node.children.length; i++) {
      const child = node.children[i];
      const isLast = i === node.children.length - 1;
      const childPrefix = prefix + (isLast ? '    └── ' : '    ├── ');
      out += renderAsciiProcessTree(child, childPrefix, _seen);
    }
  }

  return out;
}

function pathBasename(str) {
  if (!str) return '';
  const parts = str.split('/');
  return parts[parts.length - 1];
}
