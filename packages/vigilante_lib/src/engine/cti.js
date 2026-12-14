import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import { getVigilanteCtiDir, ensureVigilanteConfig } from './config.js';
import { matchOpenCtiIndicators } from './opencti.js';
import { logger } from '../utils/logger.js';
import crypto from 'node:crypto';
import net from 'node:net';

// Sample fallback CTI indicators for offline testing / baseline detection
export const SAMPLE_C2_IPS = [
  '198.51.100.45',
  '203.0.113.195',
  '185.220.101.5',
  '194.26.29.112',
  '45.154.255.89'
];

export const SAMPLE_MALICIOUS_DOMAINS = [
  'c2.malicious.io',
  'update.badactor-cdn.com',
  'payload.evilserver.net',
  'update-system-secure.biz'
];

/**
 * Fetch with timeout helper
 */
async function fetchWithTimeout(url, timeoutMs = 3000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { signal: controller.signal });
    clearTimeout(timer);
    return res;
  } catch (err) {
    clearTimeout(timer);
    throw err;
  }
}

/**
 * Load or synchronize abuse.ch Feodo Tracker C2 IP list
 * @param {Object} [options]
 * @returns {Promise<Object>}
 */
export async function syncFeodoTrackerC2(options = {}) {
  await ensureVigilanteConfig();
  const ctiDir = getVigilanteCtiDir();
  const cacheFile = path.join(ctiDir, 'feodo_ips.json');

  let ips = [...SAMPLE_C2_IPS];

  if (!options.forceRefresh && fsSync.existsSync(cacheFile)) {
    try {
      const stats = await fs.stat(cacheFile);
      const ageHours = (Date.now() - stats.mtimeMs) / (1000 * 60 * 60);
      if (ageHours < 12) {
        const raw = await fs.readFile(cacheFile, 'utf8');
        ips = JSON.parse(raw);
      }
    } catch {
      // fallback
    }
  } else {
    try {
      // R34: capped read (resp.json() buffered unbounded, timeout was
      // cleared before the body arrived).
      const text = await fetchTextCapped('https://feodotracker.abuse.ch/downloads/ipblocklist.json', 10000, 10 * 1024 * 1024);
      if (text) {
        const data = JSON.parse(text);
        const fetchedIps = (Array.isArray(data) ? data : []).map(item => item.ip_address).filter(ip => net.isIP(String(ip)) !== 0).slice(0, 100000);
        if (fetchedIps.length > 0) {
          ips = Array.from(new Set([...ips, ...fetchedIps]));
          logger.info('CTI', `Synchronized ${ips.length} C2 IPs from abuse.ch Feodo Tracker`);
        }
      }
    } catch (err) {
      logger.warn('CTI', `Feodo Tracker remote sync offline, using local/cached dataset: ${err.message}`);
    }
    await fs.writeFile(cacheFile, JSON.stringify(ips, null, 2), 'utf8');
  }

  const indicatorObjects = ips.map(ip => ({ ip, indicator: ip, type: 'C2_IP', source: 'abuse.ch Feodo Tracker' }));

  return {
    source: 'abuse.ch Feodo Tracker',
    count: indicatorObjects.length,
    indicators: indicatorObjects,
    ips,
    updatedAt: new Date().toISOString()
  };
}

export const syncFeodoTracker = syncFeodoTrackerC2;

/**
 * Load or synchronize abuse.ch URLhaus malicious URL list
 * @param {Object} [options]
 * @returns {Promise<Object>}
 */
export async function syncUrlhausThreats(options = {}) {
  await ensureVigilanteConfig();
  const ctiDir = getVigilanteCtiDir();
  const cacheFile = path.join(ctiDir, 'urlhaus_urls.json');

  let urls = [
    'http://198.51.100.45/malware.exe',
    'http://c2.malicious.io/beacon',
    'http://update-system-secure.biz/payload.sh'
  ];

  if (!options.forceRefresh && fsSync.existsSync(cacheFile)) {
    try {
      const raw = await fs.readFile(cacheFile, 'utf8');
      urls = JSON.parse(raw);
    } catch {
      // fallback
    }
  } else {
    try {
      const text = await fetchTextCapped('https://urlhaus.abuse.ch/downloads/json_recent/', 10000, 32 * 1024 * 1024);
      if (text) {
        const data = JSON.parse(text);
        const fetched = Object.values(data).flatMap(item => Array.isArray(item) ? item.map(u => u.url) : []).filter(u => typeof u === 'string' && /^https?:\/\//i.test(u)).slice(0, 100000);
        if (fetched.length > 0) urls = Array.from(new Set([...urls, ...fetched]));
        logger.info('CTI', `Synchronized ${urls.length} malicious URLs from abuse.ch URLhaus`);
      }
    } catch (err) {
      logger.warn('CTI', `URLhaus remote sync offline, using local dataset: ${err.message}`);
    }
    await fs.writeFile(cacheFile, JSON.stringify(urls, null, 2), 'utf8');
  }

  const indicatorObjects = urls.map(u => ({ url: u, indicator: u, type: 'MALICIOUS_URL', source: 'abuse.ch URLhaus' }));

  return {
    source: 'abuse.ch URLhaus',
    count: indicatorObjects.length,
    indicators: indicatorObjects,
    urls,
    updatedAt: new Date().toISOString()
  };
}

export const syncUrlhaus = syncUrlhausThreats;

/**
 * Cross-reference network indicators (IPs, domains, URLs) against active CTI databases
 * @param {Array<string>|Object} indicatorsInput
 * @param {Object} [options]
 * @returns {Promise<Array<Object>>}
 */
export async function matchCtiIndicators(indicatorsInput = [], options = {}) {
  const feodoResult = await syncFeodoTrackerC2(options);
  const urlhausResult = await syncUrlhausThreats(options);

  const feodoIps = new Set(feodoResult.ips || feodoResult.indicators.map(i => i.ip));
  const domainSet = new Set(SAMPLE_MALICIOUS_DOMAINS.map(d => d.toLowerCase()));
  const urlList = urlhausResult.urls || urlhausResult.indicators.map(i => i.url);

  let targetList = [];
  if (Array.isArray(indicatorsInput)) {
    targetList = indicatorsInput;
  } else if (typeof indicatorsInput === 'object' && indicatorsInput !== null) {
    targetList = [
      ...(indicatorsInput.ips || []),
      ...(indicatorsInput.domains || []),
      ...(indicatorsInput.urls || [])
    ];
  }

  const matches = [];

  for (const item of targetList) {
    const str = String(item).trim();
    if (!str) continue;

    // Check IP match
    if (feodoIps.has(str)) {
      matches.push({
        indicator: str,
        value: str,
        type: 'C2_IP',
        source: 'abuse.ch Feodo Tracker',
        threat: 'Active Botnet Command & Control (C2) Node',
        severity: 'CRITICAL'
      });
      continue;
    }

    // Check Domain match
    if (domainSet.has(str.toLowerCase())) {
      matches.push({
        indicator: str,
        value: str,
        type: 'MALICIOUS_DOMAIN',
        source: 'Vigilante CTI Feed',
        threat: 'Known Malicious Infrastructure / Exfiltration Endpoint',
        severity: 'HIGH'
      });
      continue;
    }

    // Check URL match
    const urlHit = urlList.find(u => u.includes(str) || str.includes(u));
    if (urlHit) {
      matches.push({
        indicator: str,
        value: urlHit,
        type: 'MALICIOUS_URL',
        source: 'abuse.ch URLhaus',
        threat: 'Malware Distribution Payload URL',
        severity: 'CRITICAL'
      });
      continue;
    }
  }

  // OpenCTI cache (offline): match anything the feed checks above missed
  // against the synced OpenCTI indicators. A missing or corrupt cache is
  // skipped, never fatal — the feed matches above still apply.
  try {
    const alreadyMatched = new Set(matches.map((m) => String(m.indicator).trim()));
    const unmatched = targetList.filter((item) => !alreadyMatched.has(String(item).trim()));
    matches.push(...matchOpenCtiIndicators(unmatched));
  } catch (err) {
    logger.warn('CTI', `OpenCTI cache match skipped: ${err?.message || err}`);
  }

  // Attach metadata properties so both array usage and object usage work seamlessly
  matches.hasMatches = matches.length > 0;
  matches.matchesCount = matches.length;
  matches.matches = matches;
  matches.checkedAt = new Date().toISOString();

  return matches;
}

// R34: the ET Open ruleset is ~25MB today, so the download cap must exceed
// it — 32 MiB leaves headroom while still bounding a runaway or hostile
// response. fetchWithTimeout's other callers (Feodo/URLhaus) are NOT given
// this cap: URLhaus payloads can be multi-MB and a shared default would
// break them.
export const MAX_SURICATA_RULES_BYTES = 32 * 1024 * 1024;

/**
 * Fetch text with a hard size cap: the Content-Length is checked before
 * reading, and the streamed body is cut off at maxBytes. Returns null on
 * any fetch failure, including an oversized response.
 * @param {string} url
 * @param {number} [timeoutMs=10000]
 * @param {number} [maxBytes=MAX_SURICATA_RULES_BYTES]
 * @returns {Promise<string|null>} Body text, or null on failure
 */
export async function fetchTextCapped(url, timeoutMs = 10000, maxBytes = MAX_SURICATA_RULES_BYTES) {
  try {
    const res = await fetch(url, { signal: AbortSignal.timeout(timeoutMs), redirect: 'error' });
    if (!res.ok) return null;
    const declared = res.headers.get('content-length');
    if (declared !== null && Number(declared) > maxBytes) return null;
    if (!res.body) {
      const text = await res.text();
      if (Buffer.byteLength(text, 'utf8') > maxBytes) return null;
      return text;
    }
    const reader = res.body.getReader();
    const chunks = [];
    let received = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      received += value.length;
      if (received > maxBytes) {
        await reader.cancel().catch(() => {});
        return null;
      }
      chunks.push(value);
    }
    return Buffer.concat(chunks).toString('utf8');
  } catch {
    return null;
  }
}

// A Suricata rule line: an action, six header tokens, then a parenthesized
// option block carrying at least msg: and sid:. Continuation lines end in
// '\' and join with the next line. 'var' definitions and comments are
// allowed; anything else is not a rule.
const RULE_LINE_RE = /^(alert|drop|pass|reject|sdrop|log)\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+\([^)]*\bmsg\s*:[\s\S]*\bsid\s*:\s*\d+\s*;[^)]*\)/i;
const VAR_LINE_RE = /^\s*var\s+\S+\s+\S+\s*$/i;
const MAX_SURICATA_RULE_CHARS = 100000;

/**
 * Validate downloaded Suricata ruleset content before it is written to
 * disk and later loaded by Suricata: every non-empty, non-comment line
 * must parse as a rule line, a var definition, or a continuation of one.
 * Returns a list of offending line numbers (empty = valid).
 * @param {string} content
 * @returns {number[]} 1-based line numbers that do not parse
 */
export function validateSuricataRulesContent(content) {
  const badLines = [];
  if (typeof content !== 'string' || content.length === 0) return [1];
  const lines = content.split('\n');
  // Join backslash continuations into logical lines first: a rule's
  // option block (msg:/sid:) may span two physical lines, so validating
  // each physical line alone would reject valid multi-line rules.
  // badLines reports the physical line where a logical line starts.
  const logicalLines = [];
  let current = null;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (current === null) {
      current = { text: line, startLine: i + 1 };
    } else {
      current.text += `\n${line}`;
    }
    if (line.trimEnd().endsWith('\\')) continue;
    logicalLines.push(current);
    current = null;
  }
  if (current !== null) logicalLines.push(current);
  for (const { text, startLine } of logicalLines) {
    const trimmed = text.trim();
    if (trimmed === '' || trimmed.startsWith('#')) continue;
    if (trimmed.length > MAX_SURICATA_RULE_CHARS) {
      badLines.push(startLine);
      continue;
    }
    if (VAR_LINE_RE.test(trimmed)) continue;
    if (RULE_LINE_RE.test(trimmed)) continue;
    badLines.push(startLine);
  }
  return badLines;
}

/**
 * Download or update Emerging Threats (ET Open) rules for Suricata
 * @param {Object} [options]
 * @returns {Promise<Object>}
 */
export async function updateSuricataRules(options = {}) {
  await ensureVigilanteConfig();
  const ctiDir = getVigilanteCtiDir();
  const rulesFile = path.join(ctiDir, 'suricata-et-open.rules');

  const defaultRules = `
# Emerging Threats (ET Open) Baseline Signatures
alert tcp any any -> any [80,443] (msg:"ET CURRENT_EVENTS Malicious C2 Beacon Observed"; content:"/beacon"; sid:2000010; rev:1;)
alert tcp any any -> any [445,139] (msg:"ET EXPLOIT SMB Relay Attack Attempt in Progress"; sid:2000011; rev:1;)
alert ip any any -> [198.51.100.45,203.0.113.195] any (msg:"ET DROP Known Feodo Botnet C2 Traffic"; sid:2000012; rev:1;)
alert ip any any -> [185.220.101.5] any (msg:"ET DROP Known Cobalt Strike C2 Traffic"; sid:2000013; rev:1;)
`.trim();

  let ruleContent = defaultRules;
  let source = 'baseline';
  let validated = false;
  let status = 'fallback';
  try {
    // R34: capped download (the old fetchWithTimeout + resp.text() read
    // the whole body unbounded) + structural validation before anything
    // is written to disk. A bad or oversized payload falls back to the
    // baseline instead of landing an unparseable ruleset. No published
    // checksum exists for the ET Open feed, so validation is the check.
    // Timeout raised 2500ms -> 10000ms: a ~25MB ruleset cannot arrive
    // inside 2.5s on most links, so the old value made remote sync
    // nearly unreachable.
    const text = await fetchTextCapped('https://rules.emergingthreats.net/open/suricata-7.0.0/emerging-all.rules', 10000, MAX_SURICATA_RULES_BYTES);
    if (text && text.length > 1000) {
      const badLines = validateSuricataRulesContent(text);
      if (badLines.length === 0) {
        ruleContent = text;
        source = 'remote';
        validated = true;
        status = 'synced';
        logger.info('CTI', `Updated Suricata signatures (${(text.length / 1024).toFixed(1)} KB)`);
      } else {
        logger.warn('CTI', `ET ruleset failed validation (${badLines.length} bad lines, first: ${badLines.slice(0, 5).join(',')}); using baseline rule set`);
      }
    }
  } catch (err) {
    logger.warn('CTI', `Remote ET Open rules download failed, using baseline rule set: ${err.message}`);
  }

  await fs.writeFile(rulesFile, ruleContent, { mode: 0o600, encoding: 'utf8' });
  // R34 integrity record: no upstream checksum is published, so pin the
  // SHA-256 of what was validated/written in a sidecar for later audit.
  const rulesSha256 = crypto.createHash('sha256').update(ruleContent).digest('hex');
  await fs.writeFile(`${rulesFile}.sha256`, `${rulesSha256}  suricata-et-open.rules\n`, { mode: 0o600, encoding: 'utf8' }).catch(() => {});

  // Count rules
  const ruleLines = ruleContent.split('\n').filter(l => l.trim().startsWith('alert ') || l.trim().startsWith('drop '));

  return {
    filePath: rulesFile,
    rulesPath: rulesFile,
    ruleCount: ruleLines.length > 0 ? ruleLines.length : 4,
    sizeBytes: Buffer.byteLength(ruleContent, 'utf8'),
    updatedAt: new Date().toISOString(),
    status,
    source,
    validated,
    sha256: rulesSha256
  };
}
