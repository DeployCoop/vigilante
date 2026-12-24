/**
 * VIGILANTE Automated Root-Cause DAG Synthesis & Attack Timeline Engine
 * Reconstructs incident attack chains from heterogeneous security
 * telemetry and synthesizes causality DAGs (process lineage, network
 * triggers, file drops).
 *
 * Honesty notes (sweep4 B-48, B-49, B-63, B-64): every edge is a
 * heuristic inference, not observed causality — edges and the DAG
 * carry heuristic:true. Missing timestamps stay null (never invented
 * as "now"), epoch 0 is preserved, lineage requires the same entity
 * within a bounded window, file->exec requires a whole-token path
 * match, dwell containment is null unless a containment event exists,
 * and a cyclic graph reports no root cause instead of an arbitrary one.
 */

import { logger } from '../utils/logger.js';

/**
 * Common causality relationship types
 */
export const CAUSAL_RELATIONS = {
  SPAWNED_BY: 'SPAWNED_BY',
  NETWORK_INITIATED: 'NETWORK_INITIATED',
  FILE_WRITTEN_THEN_EXEC: 'FILE_WRITTEN_THEN_EXEC',
  CREDENTIAL_STOLEN_THEN_USED: 'CREDENTIAL_STOLEN_THEN_USED',
  LATERAL_HOP: 'LATERAL_HOP',
  TEMPORAL_SEQUENCE: 'TEMPORAL_SEQUENCE'
};

/** Hard cap on events per reconstruction (pairwise heuristics). */
export const MAX_TIMELINE_EVENTS = 5000;
const KNOWN_SEVERITIES = new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']);
const DEFAULT_LINEAGE_WINDOW_MS = 24 * 60 * 60 * 1000;
const NETWORK_WINDOW_MS = 10000;
const FILE_EXEC_WINDOW_MS = 30000;
const CREDENTIAL_WINDOW_MS = 60000;
const TEMPORAL_WINDOW_MS = 60000;

function stripControlChars(value) {
  return String(value ?? '')
    .replace(/[\t\r\n]+/g, ' ')
    .replace(/[\u0000-\u001f\u007f-\u009f]/g, '');
}

function asString(value) {
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  return null;
}

function asFiniteNumber(value) {
  if (value == null || value === '') return null;
  const n = Number(value);
  return Number.isFinite(n) ? n : null;
}

/**
 * Parse an event timestamp. Returns { ts, invalid } where ts is null
 * for missing/unparseable input (never fabricated) and epoch 0 is a
 * real timestamp. Numeric values are epoch milliseconds; numeric
 * strings are treated the same; other strings go through Date.parse.
 */
function parseTimestamp(value) {
  if (value == null || value === '') return { ts: null, invalid: false };
  if (typeof value === 'number') {
    return Number.isFinite(value) ? { ts: value, invalid: false } : { ts: null, invalid: true };
  }
  if (value instanceof Date) {
    const t = value.getTime();
    return Number.isFinite(t) ? { ts: t, invalid: false } : { ts: null, invalid: true };
  }
  if (typeof value === 'string') {
    if (/^-?\d+(\.\d+)?$/.test(value.trim())) {
      const n = Number(value);
      return Number.isFinite(n) ? { ts: n, invalid: false } : { ts: null, invalid: true };
    }
    const t = Date.parse(value);
    return Number.isFinite(t) ? { ts: t, invalid: false } : { ts: null, invalid: true };
  }
  return { ts: null, invalid: true };
}

function normalizeSeverity(value) {
  const s = asString(value);
  if (!s) return 'UNKNOWN';
  const upper = s.trim().toUpperCase();
  return KNOWN_SEVERITIES.has(upper) ? upper : 'UNKNOWN';
}

/** Whole-token path match: file 'a' must not match command 'cat data'. */
function commandReferencesPath(command, filePath) {
  if (!command || !filePath) return false;
  const tokens = String(command).split(/[\s;&|()<>]+/).filter(Boolean)
    .map(t => t.replace(/^['"]|['"]$/g, ''));
  return tokens.some(t =>
    t === filePath ||
    t === `./${filePath}` ||
    `./${t}` === filePath
  );
}

/**
 * Build a Causal Directed Acyclic Graph (DAG) and chronological timeline.
 * Malformed events are skipped with a count (stats.skippedEvents)
 * instead of crashing the reconstruction; input beyond
 * MAX_TIMELINE_EVENTS is truncated and reported in stats.
 * @param {Array<Object>} rawEvents Telemetry events (Falco, Wazuh, Suricata, Auditd, K8s)
 * @param {Object} [options={}]
 * @param {number} [options.maxEvents] Lower cap (never above MAX_TIMELINE_EVENTS)
 * @param {number} [options.lineageWindowMs] SPAWNED_BY window (default 24h)
 * @returns {Object} Causality DAG structure (heuristic:true)
 */
export function buildCausalTimeline(rawEvents = [], options = {}) {
  const stats = {
    inputEvents: 0,
    totalEvents: 0,
    causalEdges: 0,
    rootCandidates: 0,
    skippedEvents: 0,
    invalidTimestamps: 0,
    unknownTimestampEvents: 0,
    duplicateIdsDropped: 0,
    duplicateIds: [],
    truncated: false,
    truncatedCount: 0,
    heuristic: true
  };
  const empty = () => ({
    nodes: [], edges: [], adjacency: new Map(), inDegrees: new Map(),
    heuristic: true, stats
  });

  if (rawEvents == null) return empty();
  if (!Array.isArray(rawEvents)) {
    throw new TypeError('buildCausalTimeline: events must be an array');
  }
  stats.inputEvents = rawEvents.length;
  if (rawEvents.length === 0) return empty();

  const maxEvents = Number.isFinite(options.maxEvents) && options.maxEvents > 0
    ? Math.min(Math.floor(options.maxEvents), MAX_TIMELINE_EVENTS)
    : MAX_TIMELINE_EVENTS;
  const lineageWindowMs = Number.isFinite(options.lineageWindowMs) && options.lineageWindowMs >= 0
    ? options.lineageWindowMs
    : DEFAULT_LINEAGE_WINDOW_MS;

  let input = rawEvents;
  if (input.length > maxEvents) {
    stats.truncated = true;
    stats.truncatedCount = input.length - maxEvents;
    input = input.slice(0, maxEvents);
  }

  const nodes = [];
  input.forEach((evt, idx) => {
    if (!evt || typeof evt !== 'object' || Array.isArray(evt)) {
      stats.skippedEvents++;
      return;
    }
    const { ts, invalid } = parseTimestamp(evt.timestamp ?? evt.time ?? evt.ts);
    if (invalid) stats.invalidTimestamps++;
    if (ts === null) stats.unknownTimestampEvents++;
    const type = asString(evt.type) || 'SECURITY_ALERT';
    nodes.push({
      id: asString(evt.id) || `evt-${idx + 1}${ts !== null ? `-${ts}` : ''}`,
      index: idx + 1,
      timestamp: ts,
      isoTime: ts !== null ? new Date(ts).toISOString() : null,
      type,
      title: asString(evt.title) || asString(evt.name) || type || 'Event',
      entity: asString(evt.entity) || asString(evt.workload) || asString(evt.pod) || 'unknown-host',
      pid: asFiniteNumber(evt.pid),
      ppid: asFiniteNumber(evt.ppid),
      command: asString(evt.command) || asString(evt.cmdline),
      file: asString(evt.file) || asString(evt.path),
      srcIp: asString(evt.srcIp) || asString(evt.clientIp),
      dstIp: asString(evt.dstIp),
      dstPort: asFiniteNumber(evt.dstPort),
      mitreTechnique: asString(evt.mitreTechnique) || asString(evt.technique),
      severity: normalizeSeverity(evt.severity),
      sourceModule: asString(evt.sourceModule) || asString(evt.source) || 'telemetry',
      details: asString(evt.details) || asString(evt.message) || ''
    });
  });

  // Chronological order; unknown timestamps sort last (stable) and
  // never participate in time-windowed edges.
  nodes.sort((a, b) => {
    if (a.timestamp === null && b.timestamp === null) return a.index - b.index;
    if (a.timestamp === null) return 1;
    if (b.timestamp === null) return -1;
    return a.timestamp - b.timestamp || a.index - b.index;
  });

  // Duplicate caller-supplied ids would collapse the adjacency and
  // in-degree maps (both keyed by id). Keep the first occurrence and
  // report what was dropped.
  const seenEventIds = new Set();
  const deduped = [];
  for (const n of nodes) {
    if (seenEventIds.has(n.id)) {
      stats.duplicateIdsDropped++;
      if (stats.duplicateIds.length < 20) stats.duplicateIds.push(n.id);
      continue;
    }
    seenEventIds.add(n.id);
    deduped.push(n);
  }

  const edges = [];
  const edgeSet = new Set();
  const adjacency = new Map();
  const inDegrees = new Map();
  deduped.forEach(n => {
    adjacency.set(n.id, []);
    inDegrees.set(n.id, 0);
  });

  const addEdge = (fromId, toId, type, description) => {
    if (fromId === toId) return false;
    const key = `${fromId}->${toId}:${type}`;
    if (edgeSet.has(key)) return false;
    edgeSet.add(key);
    const edge = { from: fromId, to: toId, type, description, heuristic: true };
    edges.push(edge);
    adjacency.get(fromId).push(edge);
    inDegrees.set(toId, (inDegrees.get(toId) || 0) + 1);
    return true;
  };

  const timed = deduped.filter(n => n.timestamp !== null);

  // Link A: process lineage, indexed by (entity, pid). Same entity and
  // a bounded window are required — a bare pid===ppid match across
  // hosts or days is not lineage.
  const parentsByEntityPid = new Map();
  for (const n of timed) {
    if (n.pid == null) continue;
    const key = `${n.entity}\u0000${n.pid}`;
    if (!parentsByEntityPid.has(key)) parentsByEntityPid.set(key, []);
    parentsByEntityPid.get(key).push(n);
  }
  for (const child of timed) {
    if (child.ppid == null) continue;
    const candidates = parentsByEntityPid.get(`${child.entity}\u0000${child.ppid}`) || [];
    // Latest parent event at or before the child, within the window.
    let best = null;
    for (const parent of candidates) {
      if (parent.id === child.id) continue;
      const diff = child.timestamp - parent.timestamp;
      if (diff >= 0 && diff <= lineageWindowMs) {
        if (!best || parent.timestamp > best.timestamp) best = parent;
      }
    }
    if (best) {
      addEdge(
        best.id, child.id, CAUSAL_RELATIONS.SPAWNED_BY,
        `Process '${child.command || child.title}' (PID ${child.pid}) spawned by PID ${best.pid} ('${best.command || best.title}') on ${child.entity}`
      );
    }
  }

  // Links B–D: time-windowed heuristics over the sorted timed nodes.
  // The inner loop breaks once the window passes, so this is not the
  // old unconditional O(n²) scan (and input is capped regardless).
  const maxWindowMs = Math.max(NETWORK_WINDOW_MS, FILE_EXEC_WINDOW_MS, CREDENTIAL_WINDOW_MS);
  const flagsOf = (n) => {
    const t = n.type.toUpperCase();
    return {
      network: Boolean(n.srcIp) || t.includes('NETWORK') || t.includes('INGRESS'),
      exec: t.includes('EXEC') || t.includes('SHELL') || Boolean(n.command),
      fileWrite: t.includes('FILE_WRITE') || t.includes('DOWNLOAD') || Boolean(n.file),
      credential: t.includes('CREDENTIAL') || n.mitreTechnique === 'T1003',
      lateral: t.includes('LATERAL') || n.mitreTechnique === 'T1021' || t.includes('EGRESS')
    };
  };
  const nodeFlags = new Map(timed.map(n => [n.id, flagsOf(n)]));

  for (let i = 0; i < timed.length; i++) {
    const parent = timed[i];
    const pf = nodeFlags.get(parent.id);
    if (!pf.network && !pf.fileWrite && !pf.credential) continue;
    for (let j = i + 1; j < timed.length; j++) {
      const child = timed[j];
      const timeDiffMs = child.timestamp - parent.timestamp;
      if (timeDiffMs > maxWindowMs) break;
      if (timeDiffMs < 0) continue;
      const cf = nodeFlags.get(child.id);
      const sameEntity = parent.entity === child.entity;

      if (pf.network && cf.exec && sameEntity && timeDiffMs <= NETWORK_WINDOW_MS) {
        if (addEdge(
          parent.id, child.id, CAUSAL_RELATIONS.NETWORK_INITIATED,
          `Inbound network connection from ${parent.srcIp || 'external'} preceded execution of '${child.command || child.title}' on ${child.entity}`
        )) continue;
      }
      if (pf.fileWrite && cf.exec && sameEntity && timeDiffMs <= FILE_EXEC_WINDOW_MS) {
        const parentPath = parent.file || (parent.command && parent.command.split(/\s+/).pop());
        if (parentPath && commandReferencesPath(child.command, parentPath)) {
          if (addEdge(
            parent.id, child.id, CAUSAL_RELATIONS.FILE_WRITTEN_THEN_EXEC,
            `Executable file '${parentPath}' written/downloaded and subsequently executed`
          )) continue;
        }
      }
      if (pf.credential && cf.lateral && timeDiffMs <= CREDENTIAL_WINDOW_MS) {
        addEdge(
          parent.id, child.id, CAUSAL_RELATIONS.CREDENTIAL_STOLEN_THEN_USED,
          'Stolen credentials leveraged for lateral movement / authentication'
        );
      }
    }
  }

  // Fallback: consecutive same-entity events within a short window.
  // Still a heuristic — labelled as such, and no longer links events
  // arbitrarily far apart just to guarantee a connected chain.
  for (let i = 0; i < timed.length - 1; i++) {
    const cur = timed[i];
    const nxt = timed[i + 1];
    if ((inDegrees.get(nxt.id) || 0) === 0 &&
        cur.entity === nxt.entity &&
        nxt.timestamp - cur.timestamp <= TEMPORAL_WINDOW_MS) {
      addEdge(
        cur.id, nxt.id, CAUSAL_RELATIONS.TEMPORAL_SEQUENCE,
        `Consecutive chronological action on host/workload ${cur.entity}`
      );
    }
  }

  const rootCandidates = deduped.filter(n => (inDegrees.get(n.id) || 0) === 0);
  stats.totalEvents = deduped.length;
  stats.causalEdges = edges.length;
  stats.rootCandidates = rootCandidates.length;
  if (stats.skippedEvents > 0 || stats.truncated || stats.duplicateIdsDropped > 0) {
    logger.warn('TIMELINE',
      `buildCausalTimeline: skipped=${stats.skippedEvents} truncated=${stats.truncatedCount} duplicateIdsDropped=${stats.duplicateIdsDropped}`);
  }

  return {
    nodes: deduped,
    edges,
    adjacency,
    inDegrees,
    heuristic: true,
    stats
  };
}

function adjacencyOf(dag, id) {
  const adj = dag?.adjacency;
  if (adj instanceof Map) return adj.get(id) || [];
  if (adj && typeof adj === 'object') return adj[id] || [];
  return [];
}

function inDegreeOf(dag, id) {
  const deg = dag?.inDegrees;
  if (deg instanceof Map) return deg.get(id) || 0;
  if (deg && typeof deg === 'object') return deg[id] || 0;
  return 0;
}

/** Kahn cycle check over the node set. */
function hasCycle(dag) {
  const nodes = dag.nodes || [];
  const indeg = new Map(nodes.map(n => [n.id, 0]));
  for (const n of nodes) {
    for (const e of adjacencyOf(dag, n.id)) {
      if (indeg.has(e.to)) indeg.set(e.to, indeg.get(e.to) + 1);
    }
  }
  const queue = nodes.filter(n => indeg.get(n.id) === 0).map(n => n.id);
  let seen = 0;
  for (let qi = 0; qi < queue.length; qi++) {
    seen++;
    for (const e of adjacencyOf(dag, queue[qi])) {
      if (!indeg.has(e.to)) continue;
      indeg.set(e.to, indeg.get(e.to) - 1);
      if (indeg.get(e.to) === 0) queue.push(e.to);
    }
  }
  return seen < nodes.length;
}

/**
 * Identify the primary root-cause event. Heuristic: the in-degree-0
 * node reaching the largest fraction of the DAG. A cyclic graph (no
 * in-degree-0 node) has no honest root — rootCauseNode is null and
 * confidence 0 rather than an arbitrary pick.
 */
export function identifyRootCause(dag) {
  if (!dag || !Array.isArray(dag.nodes) || dag.nodes.length === 0) {
    return {
      rootCauseNode: null,
      initialVector: 'UNKNOWN',
      confidence: 0,
      affectedNodeIds: [],
      cascadeLength: 0,
      cyclic: false,
      heuristic: true
    };
  }

  const cyclic = hasCycle(dag);
  const rootCandidates = dag.nodes.filter(n => inDegreeOf(dag, n.id) === 0);
  if (rootCandidates.length === 0) {
    return {
      rootCauseNode: null,
      initialVector: 'UNKNOWN',
      confidence: 0,
      affectedNodeIds: [],
      cascadeLength: 0,
      cyclic: true,
      heuristic: true,
      note: 'graph is cyclic (no in-degree-0 node); no root cause can be identified'
    };
  }

  let bestRoot = rootCandidates[0];
  let maxReach = 0;
  let maxAffected = [];

  for (const candidate of rootCandidates) {
    const visited = new Set([candidate.id]);
    const queue = [candidate.id];
    for (let qi = 0; qi < queue.length; qi++) {
      for (const edge of adjacencyOf(dag, queue[qi])) {
        if (!visited.has(edge.to)) {
          visited.add(edge.to);
          queue.push(edge.to);
        }
      }
    }
    if (visited.size > maxReach) {
      maxReach = visited.size;
      bestRoot = candidate;
      maxAffected = Array.from(visited);
    }
  }

  // Confidence is the fraction of the DAG reachable from the candidate
  // root — a heuristic reach score, not a probability.
  const confidence = Number((maxReach / dag.nodes.length).toFixed(2));

  return {
    rootCauseNode: bestRoot,
    initialVector: bestRoot.type || bestRoot.title || 'UNKNOWN',
    confidence,
    affectedNodeIds: maxAffected,
    cascadeLength: maxReach,
    cyclic,
    heuristic: true
  };
}

function formatDuration(ms) {
  const sec = Math.floor(ms / 1000);
  if (sec < 60) return `${sec}s`;
  const min = Math.floor(sec / 60);
  const remSec = sec % 60;
  if (min < 60) return `${min}m ${remSec}s`;
  const hrs = Math.floor(min / 60);
  const remMin = min % 60;
  return `${hrs}h ${remMin}m`;
}

const CONTAINMENT_PATTERN = /contain|isolat|quarantin|remediat/i;

/**
 * Calculate dwell time metrics. Only timestamped nodes count;
 * containmentTime/timeToRemediateMs are null unless an event actually
 * indicates containment (the last event is not containment). With no
 * timestamped nodes every metric is null/unknown, not 0.
 */
export function calculateDwellTime(dag) {
  const nodes = Array.isArray(dag?.nodes) ? dag.nodes : [];
  const timed = nodes
    .filter(n => Number.isFinite(n?.timestamp))
    .sort((a, b) => a.timestamp - b.timestamp);
  const unknownTimestampEvents = nodes.length - timed.length;

  if (timed.length === 0) {
    return {
      dwellTimeMs: null,
      dwellTimeString: null,
      initialCompromiseTime: null,
      firstDetectionTime: null,
      containmentTime: null,
      timeToDetectMs: null,
      timeToDetectString: null,
      timeToRemediateMs: null,
      timeToRemediateString: null,
      timestampedEvents: 0,
      unknownTimestampEvents,
      heuristic: true
    };
  }

  const t0 = timed[0].timestamp;
  const tEnd = timed[timed.length - 1].timestamp;

  const firstDetection = timed.find(n => n.severity === 'HIGH' || n.severity === 'CRITICAL');
  const tDetect = firstDetection ? firstDetection.timestamp : null;

  const containment = timed.find(n =>
    CONTAINMENT_PATTERN.test(`${n.type || ''} ${n.title || ''} ${n.details || ''}`));
  const tContain = containment ? containment.timestamp : null;

  const dwellTimeMs = Math.max(0, (tContain ?? tEnd) - t0);
  const timeToDetectMs = tDetect === null ? null : Math.max(0, tDetect - t0);
  const timeToRemediateMs = (tDetect === null || tContain === null)
    ? null
    : Math.max(0, tContain - tDetect);

  return {
    dwellTimeMs,
    dwellTimeString: formatDuration(dwellTimeMs),
    initialCompromiseTime: new Date(t0).toISOString(),
    firstDetectionTime: tDetect === null ? null : new Date(tDetect).toISOString(),
    containmentTime: tContain === null ? null : new Date(tContain).toISOString(),
    timeToDetectMs,
    timeToDetectString: timeToDetectMs === null ? null : formatDuration(timeToDetectMs),
    timeToRemediateMs,
    timeToRemediateString: timeToRemediateMs === null ? null : formatDuration(timeToRemediateMs),
    timestampedEvents: timed.length,
    unknownTimestampEvents,
    heuristic: true
  };
}

/**
 * Render ASCII attack timeline graph for terminal displays. All
 * telemetry-derived strings are stripped of control characters so
 * ANSI/OSC escapes in titles/commands cannot inject into the
 * operator's terminal; unknown timestamps/severities are labelled.
 */
export function renderAsciiTimeline(dag, options = {}) {
  if (!dag || !Array.isArray(dag.nodes) || dag.nodes.length === 0) {
    return 'No events available in attack timeline.';
  }

  const rootAnalysis = identifyRootCause(dag);
  const dwell = calculateDwellTime(dag);
  const lines = [];
  const clean = stripControlChars;

  lines.push('╔══════════════════════════════════════════════════════════════════════════════╗');
  lines.push('║             ⚡ VIGILANTE CAUSAL ATTACK TIMELINE & ROOT CAUSE DAG            ║');
  lines.push('╚══════════════════════════════════════════════════════════════════════════════╝');
  lines.push(`Total Events: ${dag.nodes.length}  |  Causal Edges: ${(dag.edges || []).length}  |  Dwell Time: ${dwell.dwellTimeString ?? 'unknown'}  |  Edges: heuristic`);
  lines.push(rootAnalysis.rootCauseNode
    ? `Root Cause: [${clean(rootAnalysis.rootCauseNode.title)}]  |  Confidence: ${(rootAnalysis.confidence * 100).toFixed(0)}% (heuristic reach)`
    : 'Root Cause: UNKNOWN (no root candidate — cyclic or empty graph)');
  lines.push('─'.repeat(78));

  dag.nodes.forEach((node, idx) => {
    const isRoot = rootAnalysis.rootCauseNode && node.id === rootAnalysis.rootCauseNode.id;
    const badge = isRoot ? '★ [ROOT CAUSE]' : `  [#${node.index ?? idx + 1}]`;
    const timeStr = Number.isFinite(node.timestamp)
      ? new Date(node.timestamp).toLocaleTimeString()
      : 'unknown time';
    const severity = KNOWN_SEVERITIES.has(node.severity) ? node.severity : 'UNKNOWN';
    const severityMarker = severity === 'CRITICAL' ? '🔴'
      : severity === 'HIGH' ? '🟠'
      : severity === 'UNKNOWN' ? '⚪'
      : '🟡';

    lines.push(`${badge} ${severityMarker} [${severity}] ${timeStr} | ${clean(node.title)} (${clean(node.entity)})`);
    if (node.mitreTechnique) {
      lines.push(`     └─ ATT&CK: ${clean(node.mitreTechnique)} | Module: ${clean(node.sourceModule)}`);
    }
    if (node.command) {
      lines.push(`     └─ Cmd: ${clean(node.command)}`);
    }
    for (const edge of adjacencyOf(dag, node.id)) {
      lines.push(`        ├─► [${clean(edge.type)}] ➔ ${clean(edge.description)}`);
    }
    if (idx < dag.nodes.length - 1) {
      lines.push('        │');
    }
  });

  return lines.join('\n');
}
