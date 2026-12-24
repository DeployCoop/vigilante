import { execa } from 'execa';
import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {
  getVigilantePcapDir,
  ensureVigilanteConfig,
  getHostEvidenceDir,
  assertDnsLabel,
  resolvePathInside
} from './config.js';
import { autoSignIfConfigured } from './gpg.js';
import { saveEvidenceFile } from './evidence.js';
import { logger } from '../utils/logger.js';

/**
 * Traffic parsers (sweep4 B-43..B-45, B-65, B-66).
 *
 * Content vs file is explicit: parseSuricataEve()/parseZeekConnLogs()
 * parse the string they are given as content — a string that happens
 * to be an existing path is NEVER silently read from disk. Reading a
 * file requires options.fromFile === true or the parse*File() helpers,
 * which stat first, read at most maxBytes, and throw on read failure
 * instead of returning an empty "clean" result.
 *
 * Both parsers cap input bytes/lines and retained arrays, and report
 * parseErrors / truncated / true totals so truncation is never silent.
 */
export const MAX_TRAFFIC_INPUT_BYTES = 10 * 1024 * 1024;
export const MAX_TRAFFIC_INPUT_LINES = 100000;
const MAX_RETAINED_ALERTS = 1000;
const MAX_RETAINED_EVENTS = 100;
const MAX_RETAINED_CONNECTIONS = 500;
const MAX_RETAINED_SUSPICIOUS = 100;

function resolveCaps(options = {}) {
  const maxBytes = Number.isFinite(options.maxBytes) && options.maxBytes > 0
    ? Math.min(Math.floor(options.maxBytes), MAX_TRAFFIC_INPUT_BYTES)
    : MAX_TRAFFIC_INPUT_BYTES;
  const maxLines = Number.isFinite(options.maxLines) && options.maxLines > 0
    ? Math.min(Math.floor(options.maxLines), MAX_TRAFFIC_INPUT_LINES)
    : MAX_TRAFFIC_INPUT_LINES;
  return { maxBytes, maxLines };
}

/**
 * Obtain input text under the caps. Throws on read failure (fromFile)
 * and on non-string content; returns { text, truncated, inputBytes }.
 */
function readTrafficInput(contentOrPath, options, label) {
  const { maxBytes, maxLines } = resolveCaps(options);
  let text;
  let truncated = false;
  let inputBytes = 0;

  if (options.fromFile === true) {
    if (typeof contentOrPath !== 'string' || !contentOrPath) {
      throw new TypeError(`${label}: fromFile requires a file path string`);
    }
    // Stat before reading so a multi-GB file is never slurped whole;
    // read at most maxBytes from the opened fd.
    const fd = fsSync.openSync(contentOrPath, 'r'); // throws on failure
    try {
      const st = fsSync.fstatSync(fd);
      if (!st.isFile()) throw new Error(`${label}: '${contentOrPath}' is not a regular file`);
      inputBytes = st.size;
      const toRead = Math.min(st.size, maxBytes);
      truncated = st.size > maxBytes;
      const buf = Buffer.alloc(toRead);
      let off = 0;
      while (off < toRead) {
        const n = fsSync.readSync(fd, buf, off, toRead - off, off);
        if (n === 0) break;
        off += n;
      }
      text = buf.subarray(0, off).toString('utf8');
    } finally {
      fsSync.closeSync(fd);
    }
  } else {
    if (typeof contentOrPath !== 'string') {
      throw new TypeError(
        `${label}: expected content string (pass { fromFile: true } or use the *File helper to read a path)`
      );
    }
    inputBytes = Buffer.byteLength(contentOrPath, 'utf8');
    text = contentOrPath;
    if (inputBytes > maxBytes) {
      text = Buffer.from(contentOrPath, 'utf8').subarray(0, maxBytes).toString('utf8');
      truncated = true;
    }
  }

  let lines = text.split('\n').filter(l => l.trim().length > 0);
  const totalLines = lines.length;
  if (lines.length > maxLines) {
    lines = lines.slice(0, maxLines);
    truncated = true;
  }
  return { lines, totalLines, truncated, inputBytes };
}

function coercePort(value) {
  if (value == null || value === '' || value === '-') return null;
  const n = Number(value);
  return Number.isInteger(n) && n >= 0 && n <= 65535 ? n : null;
}

function topEntries(counts, keyName) {
  return Object.entries(counts)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10)
    .map(([k, count]) => ({ [keyName]: k, count }));
}

/**
 * Parse Suricata eve.json NDJSON content.
 * @param {string} content NDJSON text (or a path iff options.fromFile)
 * @param {Object} [options] { fromFile, maxBytes, maxLines }
 */
export function parseSuricataEve(content, options = {}) {
  const { lines, totalLines, truncated: inputTruncated, inputBytes } =
    readTrafficInput(content, options, 'parseSuricataEve');

  const alerts = [];
  const dnsEvents = [];
  const httpEvents = [];
  const tlsEvents = [];
  const flowEvents = [];
  const anomalyEvents = [];
  const counts = { alert: 0, dns: 0, http: 0, tls: 0, flow: 0, anomaly: 0, other: 0 };
  let parseErrors = 0;
  let parsedEvents = 0;

  const categoryCounts = {};
  const signatureCounts = {};
  const srcIpCounts = {};
  const destIpCounts = {};
  const severityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };

  const retain = (arr, item, cap) => { if (arr.length < cap) arr.push(item); };

  for (const line of lines) {
    let ev;
    try {
      ev = JSON.parse(line);
    } catch {
      parseErrors++;
      continue;
    }
    if (!ev || typeof ev !== 'object' || Array.isArray(ev)) {
      parseErrors++;
      continue;
    }
    parsedEvents++;
    const evType = typeof ev.event_type === 'string' ? ev.event_type : 'unknown';

    if (evType === 'alert') {
      counts.alert++;
      const alertData = (ev.alert && typeof ev.alert === 'object') ? ev.alert : {};
      let normSev = 'medium';
      if (alertData.severity === 1) normSev = 'critical';
      else if (alertData.severity === 2) normSev = 'high';
      else if (alertData.severity === 3) normSev = 'medium';
      else if (Number(alertData.severity) >= 4) normSev = 'low';

      severityCounts[normSev] = (severityCounts[normSev] || 0) + 1;
      const cat = typeof alertData.category === 'string' ? alertData.category : 'Uncategorized';
      categoryCounts[cat] = (categoryCounts[cat] || 0) + 1;
      const sig = typeof alertData.signature === 'string' ? alertData.signature : 'Generic Detection';
      signatureCounts[sig] = (signatureCounts[sig] || 0) + 1;
      if (ev.src_ip) srcIpCounts[ev.src_ip] = (srcIpCounts[ev.src_ip] || 0) + 1;
      if (ev.dest_ip) destIpCounts[ev.dest_ip] = (destIpCounts[ev.dest_ip] || 0) + 1;

      retain(alerts, {
        timestamp: ev.timestamp ?? null,
        eventType: 'alert',
        srcIp: ev.src_ip ?? null,
        srcPort: coercePort(ev.src_port),
        destIp: ev.dest_ip ?? null,
        destPort: coercePort(ev.dest_port),
        proto: ev.proto ?? null,
        severity: normSev,
        rawSeverity: alertData.severity ?? null,
        signature: sig,
        signatureId: alertData.signature_id ?? null,
        category: cat,
        action: alertData.action ?? null,
        metadata: (alertData.metadata && typeof alertData.metadata === 'object') ? alertData.metadata : {}
      }, MAX_RETAINED_ALERTS);
    } else if (evType === 'dns') {
      counts.dns++;
      retain(dnsEvents, {
        timestamp: ev.timestamp ?? null, srcIp: ev.src_ip ?? null, destIp: ev.dest_ip ?? null,
        type: ev.dns?.type ?? null, rrname: ev.dns?.rrname ?? null,
        rrtype: ev.dns?.rrtype ?? null, rcode: ev.dns?.rcode ?? null
      }, MAX_RETAINED_EVENTS);
    } else if (evType === 'http') {
      counts.http++;
      retain(httpEvents, {
        timestamp: ev.timestamp ?? null, srcIp: ev.src_ip ?? null, destIp: ev.dest_ip ?? null,
        hostname: ev.http?.hostname ?? null, url: ev.http?.url ?? null,
        httpMethod: ev.http?.http_method ?? null, status: ev.http?.status ?? null,
        userAgent: ev.http?.http_user_agent ?? null
      }, MAX_RETAINED_EVENTS);
    } else if (evType === 'tls') {
      counts.tls++;
      retain(tlsEvents, {
        timestamp: ev.timestamp ?? null, srcIp: ev.src_ip ?? null, destIp: ev.dest_ip ?? null,
        subject: ev.tls?.subject ?? null, issuerdn: ev.tls?.issuerdn ?? null,
        sni: ev.tls?.sni ?? null, version: ev.tls?.version ?? null
      }, MAX_RETAINED_EVENTS);
    } else if (evType === 'flow') {
      counts.flow++;
      retain(flowEvents, {
        timestamp: ev.timestamp ?? null, srcIp: ev.src_ip ?? null, destIp: ev.dest_ip ?? null,
        proto: ev.proto ?? null,
        bytesToServer: ev.flow?.bytes_toserver ?? null,
        bytesToClient: ev.flow?.bytes_toclient ?? null
      }, MAX_RETAINED_EVENTS);
    } else if (evType === 'anomaly') {
      counts.anomaly++;
      retain(anomalyEvents, {
        timestamp: ev.timestamp ?? null, srcIp: ev.src_ip ?? null,
        destIp: ev.dest_ip ?? null, anomaly: ev.anomaly ?? null
      }, MAX_RETAINED_ALERTS);
    } else {
      counts.other++;
    }
  }

  const retainedTruncated =
    alerts.length < counts.alert || dnsEvents.length < counts.dns ||
    httpEvents.length < counts.http || tlsEvents.length < counts.tls ||
    flowEvents.length < counts.flow || anomalyEvents.length < counts.anomaly;

  return {
    // totalEvents is the number of events actually parsed; malformed
    // lines are in parseErrors and raw line count in totalLines.
    totalEvents: parsedEvents,
    totalLines,
    parseErrors,
    truncated: inputTruncated || retainedTruncated,
    inputBytes,
    counts,
    alerts,
    dnsEvents,
    httpEvents,
    tlsEvents,
    flowEvents,
    anomalyEvents,
    statistics: {
      alertCount: counts.alert,
      severityCounts,
      topCategories: topEntries(categoryCounts, 'category'),
      topSignatures: topEntries(signatureCounts, 'signature'),
      topSources: topEntries(srcIpCounts, 'ip'),
      topDestinations: topEntries(destIpCounts, 'ip')
    }
  };
}

/** Read + parse a Suricata eve.json file (capped, throws on failure). */
export function parseSuricataEveFile(filePath, options = {}) {
  return parseSuricataEve(filePath, { ...options, fromFile: true });
}

const SUSPICIOUS_CONN_STATES = new Set(['S0', 'REJ', 'RSTO', 'RSTR']);
const COMMON_PRIVILEGED_PORTS = new Set([80, 443, 53, 22]);

/**
 * One suspicious-connection heuristic for BOTH Zeek formats (B-65):
 * same log, same suspicious set, regardless of JSON vs TSV. Ports are
 * compared numerically.
 */
function isSuspiciousZeekConn(connState, destPort) {
  if (SUSPICIOUS_CONN_STATES.has(connState)) return true;
  if (destPort === 4444) return true;
  if (destPort != null && destPort < 1024 && !COMMON_PRIVILEGED_PORTS.has(destPort)) return true;
  return false;
}

/**
 * Parse Zeek conn.log content (TSV or JSON lines).
 * @param {string} content log text (or a path iff options.fromFile)
 * @param {Object} [options] { fromFile, maxBytes, maxLines }
 */
export function parseZeekConnLogs(content, options = {}) {
  const { lines, totalLines, truncated: inputTruncated, inputBytes } =
    readTrafficInput(content, options, 'parseZeekConnLogs');

  const connections = [];
  const suspiciousConns = [];
  const serviceCounts = {};
  const origIpCounts = {};
  const respIpCounts = {};
  let totalBytes = 0;
  let totalConnections = 0;
  let suspiciousCount = 0;
  let parseErrors = 0;

  const record = (connObj) => {
    totalConnections++;
    if (connObj.service && connObj.service !== 'unknown') {
      serviceCounts[connObj.service] = (serviceCounts[connObj.service] || 0) + 1;
    }
    if (connObj.srcIp) origIpCounts[connObj.srcIp] = (origIpCounts[connObj.srcIp] || 0) + 1;
    if (connObj.destIp) respIpCounts[connObj.destIp] = (respIpCounts[connObj.destIp] || 0) + 1;
    totalBytes += connObj.origBytes + connObj.respBytes;
    if (connections.length < MAX_RETAINED_CONNECTIONS) connections.push(connObj);
    if (isSuspiciousZeekConn(connObj.connState, connObj.destPort)) {
      suspiciousCount++;
      if (suspiciousConns.length < MAX_RETAINED_SUSPICIOUS) suspiciousConns.push(connObj);
    }
  };

  const num = (v) => {
    const n = Number(v);
    return Number.isFinite(n) && n > 0 ? n : 0;
  };

  if (lines.length > 0 && lines[0].trim().startsWith('{')) {
    for (const line of lines) {
      let item;
      try {
        item = JSON.parse(line);
      } catch {
        parseErrors++;
        continue;
      }
      if (!item || typeof item !== 'object' || Array.isArray(item)) {
        parseErrors++;
        continue;
      }
      const service = item.service && item.service !== '-' ? String(item.service) : 'unknown';
      record({
        timestamp: item.ts ?? null,
        uid: item.uid ?? null,
        srcIp: item['id.orig_h'] ?? item.orig_h ?? item.src_ip ?? null,
        srcPort: coercePort(item['id.orig_p'] ?? item.orig_p ?? item.src_port),
        destIp: item['id.resp_h'] ?? item.resp_h ?? item.dest_ip ?? null,
        destPort: coercePort(item['id.resp_p'] ?? item.resp_p ?? item.dest_port),
        proto: item.proto || 'tcp',
        service,
        duration: num(item.duration),
        origBytes: Math.floor(num(item.orig_bytes)),
        respBytes: Math.floor(num(item.resp_bytes)),
        connState: item.conn_state || '-',
        history: item.history || ''
      });
    }
  } else {
    // Standard Zeek TSV format. Columns are separated by the log's
    // declared separator (tab, announced in the #separator header) —
    // splitting on generic whitespace corrupts any row whose field
    // legitimately contains a space, shifting every later column.
    let fields = [];
    let separator = '\t';
    for (const line of lines) {
      if (line.startsWith('#separator')) {
        const rawSep = line.substring(10).trim();
        separator = rawSep === '\\x09' ? '\t' : (rawSep || '\t');
        continue;
      }
      if (line.startsWith('#fields')) {
        fields = line.substring(7).trim().split(separator);
        continue;
      }
      if (line.startsWith('#')) continue;

      const values = line.split(separator);
      if (fields.length === 0 || values.length < fields.length) {
        parseErrors++;
        continue;
      }
      const row = {};
      for (let i = 0; i < fields.length; i++) row[fields[i]] = values[i];

      record({
        timestamp: row.ts ?? null,
        uid: row.uid ?? null,
        srcIp: row['id.orig_h'] ?? null,
        srcPort: coercePort(row['id.orig_p']),
        destIp: row['id.resp_h'] ?? null,
        destPort: coercePort(row['id.resp_p']),
        proto: row.proto || 'tcp',
        service: row.service && row.service !== '-' ? row.service : 'unknown',
        duration: num(row.duration),
        origBytes: Math.floor(num(row.orig_bytes)),
        respBytes: Math.floor(num(row.resp_bytes)),
        connState: row.conn_state || '-',
        history: row.history || ''
      });
    }
  }

  return {
    totalConnections,
    totalLines,
    parseErrors,
    truncated: inputTruncated ||
      connections.length < totalConnections ||
      suspiciousConns.length < suspiciousCount,
    inputBytes,
    connections,
    suspiciousConnections: suspiciousConns,
    suspiciousCount,
    statistics: {
      totalBytes,
      suspiciousCount,
      uniqueServices: Object.keys(serviceCounts).length,
      topServices: topEntries(serviceCounts, 'service'),
      topSources: topEntries(origIpCounts, 'ip'),
      topDestinations: topEntries(respIpCounts, 'ip')
    }
  };
}

/** Read + parse a Zeek conn.log file (capped, throws on failure). */
export function parseZeekConnLogsFile(filePath, options = {}) {
  return parseZeekConnLogs(filePath, { ...options, fromFile: true });
}

/**
 * Summarize and correlate Suricata Eve alerts and Zeek connections.
 * With neither input present the result is UNKNOWN with score null —
 * absent data is never reported as analyzed-and-CLEAN (B-44). Counts
 * use the parsers' true totals, not the capped retained arrays. The
 * score is a fixed severity ladder, labelled heuristic.
 */
export function summarizeTrafficAlerts({ suricataResult, zeekResult } = {}) {
  const hasSuricata = Boolean(suricataResult && typeof suricataResult === 'object');
  const hasZeek = Boolean(zeekResult && typeof zeekResult === 'object');
  const analyzedAt = new Date().toISOString();

  if (!hasSuricata && !hasZeek) {
    return {
      score: null,
      riskTier: 'UNKNOWN',
      heuristic: true,
      scoreBasis: 'no Suricata or Zeek input supplied; nothing was analyzed',
      suricata: { alertCount: null, severityCounts: {}, topSignatures: [] },
      zeek: { connectionCount: null, suspiciousCount: null, totalBytes: null, topServices: [] },
      analyzedAt
    };
  }

  const alertCount = hasSuricata
    ? (suricataResult.statistics?.alertCount ?? suricataResult.counts?.alert ?? suricataResult.alerts?.length ?? 0)
    : null;
  const connectionCount = hasZeek
    ? (zeekResult.totalConnections ?? zeekResult.connections?.length ?? 0)
    : null;
  const suspiciousCount = hasZeek
    ? (zeekResult.statistics?.suspiciousCount ?? zeekResult.suspiciousCount ?? zeekResult.suspiciousConnections?.length ?? 0)
    : null;

  const threatScores = [];
  const sev = suricataResult?.statistics?.severityCounts || {};
  if (sev.critical > 0) threatScores.push(95);
  else if (sev.high > 0) threatScores.push(75);
  else if (sev.medium > 0) threatScores.push(45);
  else if (alertCount > 0) threatScores.push(20);

  if (suspiciousCount > 10) threatScores.push(60);
  else if (suspiciousCount > 0) threatScores.push(30);

  const compositeScore = threatScores.length > 0 ? Math.max(...threatScores) : 0;

  let riskTier = 'CLEAN';
  if (compositeScore >= 80) riskTier = 'CRITICAL';
  else if (compositeScore >= 60) riskTier = 'HIGH';
  else if (compositeScore >= 35) riskTier = 'MEDIUM';
  else if (compositeScore > 0) riskTier = 'LOW';

  return {
    score: compositeScore,
    riskTier,
    heuristic: true,
    scoreBasis: 'fixed severity ladder (critical 95 / high 75 / medium 45 / any alert 20; suspicious Zeek conns 60/30); not volume- or recency-weighted',
    suricata: {
      alertCount,
      severityCounts: suricataResult?.statistics?.severityCounts || {},
      topSignatures: suricataResult?.statistics?.topSignatures || []
    },
    zeek: {
      connectionCount,
      suspiciousCount,
      totalBytes: hasZeek ? (zeekResult.statistics?.totalBytes ?? 0) : null,
      topServices: zeekResult?.statistics?.topServices || []
    },
    analyzedAt
  };
}

const PCAP_MAGICS = [0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1, 0x0a0d0d0a];

/**
 * Replay a PCAP file by dropping it into the Vigilante PCAP directory
 * and dispatching to cluster pod spoolers if available.
 *
 * Hardening (B-45/B-66): namespace is DNS-label validated (and checked
 * against options.allowedNamespaces when given); the source is opened
 * once and both magic-checked and copied from that fd (no check/copy
 * TOCTOU); the staged destination is created O_EXCL with mode 0600 —
 * a pre-planted symlink or existing capture is never followed or
 * overwritten (a unique suffixed name is used instead and reported);
 * dispatch goes to one pod by default (options.maxPods / allPods to
 * widen); the evidence id is random and evidence-save failure is
 * surfaced in the result instead of swallowed.
 *
 * @param {string} pcapFilePath - Path to local .pcap or .pcapng file
 * @param {Object} [options]
 * @param {string} [options.namespace] - Namespace where suricata/zeek runs (default: 'vigilante')
 * @param {string[]} [options.allowedNamespaces] - Optional namespace allowlist
 * @param {boolean} [options.copyToPod=true] - Attempt kubectl cp to pod spooler
 * @param {number} [options.maxPods=1] - Max pods to dispatch to
 * @param {boolean} [options.allPods=false] - Dispatch to every matching pod
 * @returns {Promise<Object>} Replay status and analysis results
 */
export function replayPcap(pcapFilePath, options = {}) {
  return (async () => {
    const namespace = options.namespace || 'vigilante';
    assertDnsLabel(namespace, 'namespace');
    if (Array.isArray(options.allowedNamespaces) &&
        !options.allowedNamespaces.includes(namespace)) {
      throw new Error(`Refusing to replay into namespace '${namespace}': not in allowedNamespaces`);
    }

    await ensureVigilanteConfig();
    const pcapDir = getVigilantePcapDir();

    if (!pcapFilePath || typeof pcapFilePath !== 'string') {
      throw new Error(`PCAP file not found at: ${pcapFilePath}`);
    }
    // Only genuine capture files may be staged and shipped into cluster
    // pods: check the extension AND the magic bytes, so an arbitrary
    // readable file cannot ride this path into the suricata/zeek spool.
    const ext = path.extname(pcapFilePath).toLowerCase();
    if (!['.pcap', '.pcapng', '.cap'].includes(ext)) {
      throw new Error(`Refusing to replay '${pcapFilePath}': expected a .pcap, .pcapng, or .cap capture file`);
    }

    let srcHandle;
    try {
      srcHandle = await fs.open(pcapFilePath, 'r');
    } catch {
      throw new Error(`PCAP file not found at: ${pcapFilePath}`);
    }

    let destPcap = null;
    let destHandle = null;
    let sizeBytes = 0;
    try {
      const srcStat = await srcHandle.stat();
      if (!srcStat.isFile()) {
        throw new Error(`Refusing to replay '${pcapFilePath}': not a regular file`);
      }
      const header = Buffer.alloc(4);
      const { bytesRead } = await srcHandle.read(header, 0, 4, 0);
      const magic = bytesRead === 4 ? header.readUInt32BE(0) : 0;
      if (!PCAP_MAGICS.includes(magic)) {
        throw new Error(`Refusing to replay '${pcapFilePath}': file does not start with pcap/pcapng magic bytes`);
      }

      // Stage under the original basename when free; on EEXIST (an
      // existing capture OR a pre-planted symlink — O_EXCL refuses
      // both) fall back to a unique name rather than overwriting.
      const originalName = path.basename(pcapFilePath);
      const stem = originalName.slice(0, originalName.length - ext.length);
      const candidates = [
        originalName,
        `${stem}-${crypto.randomBytes(6).toString('hex')}${ext}`,
        `${stem}-${crypto.randomBytes(6).toString('hex')}${ext}`
      ];
      let lastErr = null;
      for (const candidate of candidates) {
        const candidatePath = resolvePathInside(pcapDir, candidate);
        try {
          destHandle = await fs.open(candidatePath, 'wx', 0o600);
          destPcap = candidatePath;
          break;
        } catch (err) {
          lastErr = err;
          if (err.code !== 'EEXIST') throw err;
        }
      }
      if (!destHandle || !destPcap) {
        throw new Error(`Could not stage PCAP in dropzone without overwriting: ${lastErr?.message}`);
      }

      // Copy from the already-open, magic-checked fd in bounded chunks.
      const chunk = Buffer.alloc(64 * 1024);
      let offset = 0;
      for (;;) {
        const { bytesRead } = await srcHandle.read(chunk, 0, chunk.length, offset);
        if (bytesRead === 0) break;
        await destHandle.write(chunk, 0, bytesRead, offset);
        offset += bytesRead;
      }
      await destHandle.sync().catch(() => {});
      sizeBytes = (await destHandle.stat()).size;
      logger.info('TRAFFIC', `Copied PCAP to local dropzone: ${destPcap}`);
    } catch (err) {
      if (destHandle) await destHandle.close().catch(() => {});
      if (destPcap) await fs.unlink(destPcap).catch(() => {});
      throw err;
    } finally {
      await srcHandle.close().catch(() => {});
      if (destHandle) await destHandle.close().catch(() => {});
    }

    const fileName = path.basename(destPcap);
    const result = {
      id: `pcap-${Date.now()}-${crypto.randomBytes(6).toString('hex')}`,
      fileName,
      originalFileName: path.basename(pcapFilePath),
      filePath: destPcap,
      sizeBytes,
      copiedToPods: false,
      timestamp: new Date().toISOString(),
      status: 'staged',
      evidenceSaved: false,
      evidenceError: null
    };

    if (options.copyToPod !== false) {
      try {
        const { stdout } = await execa('kubectl', [
          'get', 'pods', '-n', namespace,
          '-l', 'app.kubernetes.io/name in (suricata,zeek)',
          '-o', 'jsonpath={.items[*].metadata.name}'
        ], { timeout: 4000 });

        const pods = stdout.trim().split(/\s+/).filter(Boolean);
        result.podsMatched = pods.length;
        if (pods.length > 0) {
          const maxPods = options.allPods === true
            ? pods.length
            : (Number.isFinite(options.maxPods) && options.maxPods > 0
              ? Math.floor(options.maxPods)
              : 1);
          const targets = pods.slice(0, maxPods);
          result.podsAttempted = targets.length;
          result.copyResults = [];
          let successCount = 0;
          for (const pod of targets) {
            // Pod names come from kubectl output; still validate before
            // interpolating into the cp destination.
            try {
              assertDnsLabel(pod, 'pod name');
            } catch (nameErr) {
              result.copyResults.push({ pod, success: false, error: nameErr.message });
              continue;
            }
            try {
              await execa('kubectl', [
                'cp', destPcap,
                `${namespace}/${pod}:/var/log/vigilante/pcap-spool/${fileName}`
              ], { timeout: 6000 });
              logger.info('TRAFFIC', `Dispatched ${fileName} to ${pod}:/var/log/vigilante/pcap-spool/`);
              result.copyResults.push({ pod, success: true });
              successCount++;
            } catch (cpErr) {
              logger.warn('TRAFFIC', `Failed to copy PCAP to ${pod}: ${cpErr.message}`);
              result.copyResults.push({ pod, success: false, error: cpErr.message });
            }
          }
          result.copiedToPods = successCount > 0;
          result.status = successCount === targets.length
            ? 'dispatched_to_pods'
            : (successCount > 0 ? 'partially_dispatched' : 'dispatch_failed');
        }
      } catch {
        // Cluster unreachable or no pods, keep staged locally
        result.status = 'staged_locally';
      }
    }

    // Save evidence artifact; failure is surfaced, not swallowed.
    try {
      const evidenceContent = JSON.stringify(result, null, 2);
      await saveEvidenceFile('traffic', 'network-pcap', `${result.id}.json`, evidenceContent);
      result.evidenceSaved = true;
      try {
        const signInfo = await autoSignIfConfigured(
          path.join(getHostEvidenceDir('traffic', 'network-pcap'), `${result.id}.json`)
        );
        result.evidenceSigned = Boolean(signInfo?.isSigned);
      } catch (signErr) {
        result.evidenceSigned = false;
        result.evidenceError = `evidence saved but signing failed: ${signErr.message}`;
        logger.warn('TRAFFIC', result.evidenceError);
      }
    } catch (evErr) {
      result.evidenceSaved = false;
      result.evidenceError = `failed to save evidence: ${evErr.message}`;
      logger.warn('TRAFFIC', result.evidenceError);
    }

    return result;
  })();
}

/**
 * List staged PCAP files in the local dropzone. Symlink entries are
 * never followed; unreadable/vanished entries are skipped individually
 * and reported on the returned array's `skipped` property
 * ([{ name, reason }]) instead of collapsing the whole list to [].
 * A dropzone-level read failure throws.
 * @returns {Promise<Array<Object>>} array with a `skipped` property
 */
export async function listPcapRecordings() {
  await ensureVigilanteConfig();
  const pcapDir = getVigilantePcapDir();

  const entries = await fs.readdir(pcapDir, { withFileTypes: true });
  const pcaps = [];
  const skipped = [];
  for (const entry of entries) {
    const f = entry.name;
    if (!(f.endsWith('.pcap') || f.endsWith('.pcapng') || f.endsWith('.cap'))) continue;
    const p = path.join(pcapDir, f);
    try {
      const st = await fs.lstat(p);
      if (st.isSymbolicLink()) {
        skipped.push({ name: f, reason: 'symlink not followed' });
        continue;
      }
      if (!st.isFile()) {
        skipped.push({ name: f, reason: 'not a regular file' });
        continue;
      }
      pcaps.push({ name: f, path: p, sizeBytes: st.size, mtime: st.mtime });
    } catch (err) {
      skipped.push({ name: f, reason: err.message });
    }
  }
  pcaps.sort((a, b) => b.mtime - a.mtime);
  pcaps.skipped = skipped;
  return pcaps;
}
