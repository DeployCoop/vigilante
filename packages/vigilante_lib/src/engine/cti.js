import fs from 'node:fs/promises';
import path from 'node:path';
import { getVigilanteCtiDir, ensureVigilanteConfig } from './config.js';
import { matchOpenCtiIndicators } from './opencti.js';
import { logger } from '../utils/logger.js';
import crypto from 'node:crypto';
import net from 'node:net';

// Sample fallback CTI indicators for offline testing ONLY (FG-14).
// They are never merged into a fetched/cached feed set and never
// written to cache; when no real data is available they are returned
// as an explicitly synthetic sample set (dataSource:'sample'), and
// matches against them are flagged synthetic with a sample source.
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

// R34 residual: cache files were read unbounded and unvalidated (a
// corrupt or hostile feodo_ips.json / urlhaus_urls.json could OOM the
// process or smuggle non-IP/non-URL entries into matching), and the
// URLhaus cache had no TTL at all. Cache reads now stat-check the size
// before parsing, expire after the TTL, and sanitize every entry;
// oversized/stale/invalid caches are ignored and overwritten with a
// bounded dataset on the next sync (that overwrite is the prune).
export const MAX_CTI_CACHE_ITEMS = 100000;
export const MAX_FEODO_CACHE_BYTES = 16 * 1024 * 1024;
export const MAX_URLHAUS_CACHE_BYTES = 32 * 1024 * 1024;
export const CTI_CACHE_TTL_MS = 12 * 60 * 60 * 1000;
const MAX_CACHED_URL_CHARS = 2048;

/**
 * Sanitize a parsed Feodo cache / fetched IP list: strings that are
 * real IPs only, deduped and capped. Non-arrays yield [].
 * @param {unknown} value
 * @returns {string[]}
 */
export function sanitizeCachedIps(value) {
  if (!Array.isArray(value)) return [];
  const out = [];
  const seen = new Set();
  for (const item of value) {
    if (typeof item !== 'string' || item.length > 45) continue;
    const ip = item.trim();
    if (net.isIP(ip) === 0 || seen.has(ip)) continue;
    seen.add(ip);
    out.push(ip);
    if (out.length >= MAX_CTI_CACHE_ITEMS) break;
  }
  return out;
}

/**
 * Sanitize a parsed URLhaus cache / fetched URL list: http(s) URLs
 * only, length-capped, deduped and item-capped. Non-arrays yield [].
 * @param {unknown} value
 * @returns {string[]}
 */
export function sanitizeCachedUrls(value) {
  if (!Array.isArray(value)) return [];
  const out = [];
  const seen = new Set();
  for (const item of value) {
    if (typeof item !== 'string' || item.length > MAX_CACHED_URL_CHARS) continue;
    const url = item.trim();
    let parsed;
    try { parsed = new URL(url); } catch { continue; }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') continue;
    if (seen.has(url)) continue;
    seen.add(url);
    out.push(url);
    if (out.length >= MAX_CTI_CACHE_ITEMS) break;
  }
  return out;
}

/**
 * Read a JSON cache file only if it is fresh and within the size cap.
 * Returns the parsed value, or null when the cache is missing, stale,
 * oversized, or unparseable — callers then re-sync and overwrite it.
 * @param {string} cacheFile
 * @param {Object} [options]
 * @param {number} [options.maxBytes]
 * @param {number} [options.ttlMs]
 * @returns {Promise<unknown|null>}
 */
export async function readBoundedJsonCache(cacheFile, { maxBytes = MAX_URLHAUS_CACHE_BYTES, ttlMs = CTI_CACHE_TTL_MS, allowStale = false } = {}) {
  try {
    const stats = await fs.stat(cacheFile);
    if (stats.size > maxBytes) {
      logger.warn('CTI', `Ignoring oversized cache ${cacheFile}: ${stats.size} bytes over the ${maxBytes}-byte cap`);
      return null;
    }
    // FG-14: a future mtime previously made the cache immortal
    // (negative age never reaches the TTL). Clamp: mtime beyond a small
    // clock-skew allowance is treated as stale.
    const ageMs = Date.now() - stats.mtimeMs;
    if (ageMs < -5 * 60 * 1000) return null;
    if (!allowStale && ageMs >= ttlMs) return null;
    return JSON.parse(await fs.readFile(cacheFile, 'utf8'));
  } catch {
    return null;
  }
}

/** Atomic 0600 write (FG-14): tmp file in the same dir + rename, so a
 * crash never leaves a torn cache/rules file and permissions are 0600
 * even when replacing a pre-existing looser file. */
export async function writeFileAtomic0600(file, content) {
  const tmp = `${file}.tmp-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
  await fs.writeFile(tmp, content, { mode: 0o600, encoding: 'utf8', flag: 'wx' });
  try {
    await fs.rename(tmp, file);
  } catch (err) {
    await fs.unlink(tmp).catch(() => {});
    throw err;
  }
  await fs.chmod(file, 0o600).catch(() => {});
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
  const feed = 'abuse.ch Feodo Tracker';

  // FG-14: samples are NOT merged into fetched/cached sets and never
  // cached. Order: fresh cache -> remote -> stale cache (labelled) ->
  // synthetic sample set (labelled, uncached).
  let ips = [];
  let dataSource = null;
  const cached = options.forceRefresh
    ? []
    : sanitizeCachedIps(await readBoundedJsonCache(cacheFile, { maxBytes: MAX_FEODO_CACHE_BYTES }))
      .filter(ip => !SAMPLE_C2_IPS.includes(ip));
  if (cached.length > 0) {
    ips = cached;
    dataSource = 'cache';
  } else {
    try {
      const text = await fetchTextCapped('https://feodotracker.abuse.ch/downloads/ipblocklist.json', 10000, 10 * 1024 * 1024);
      if (text) {
        const data = JSON.parse(text);
        const fetchedIps = sanitizeCachedIps((Array.isArray(data) ? data : []).map(item => item?.ip_address));
        if (fetchedIps.length > 0) {
          ips = fetchedIps;
          dataSource = 'remote';
          logger.info('CTI', `Synchronized ${ips.length} C2 IPs from abuse.ch Feodo Tracker`);
          await writeFileAtomic0600(cacheFile, JSON.stringify(ips, null, 2));
        }
      }
    } catch (err) {
      logger.warn('CTI', `Feodo Tracker remote sync offline: ${err.message}`);
    }
    if (!dataSource) {
      const stale = sanitizeCachedIps(await readBoundedJsonCache(
        cacheFile, { maxBytes: MAX_FEODO_CACHE_BYTES, allowStale: true }))
        .filter(ip => !SAMPLE_C2_IPS.includes(ip));
      if (stale.length > 0) {
        ips = stale;
        dataSource = 'stale-cache';
      } else {
        ips = [...SAMPLE_C2_IPS];
        dataSource = 'sample';
      }
    }
  }

  const synthetic = dataSource === 'sample';
  const source = synthetic ? 'sample indicators (offline fallback, not abuse.ch Feodo Tracker)' : feed;
  const indicatorObjects = ips.map(ip => ({
    ip, indicator: ip, type: 'C2_IP', source, synthetic, sample: synthetic
  }));

  return {
    source,
    feed,
    dataSource,
    synthetic,
    sampleCount: synthetic ? ips.length : 0,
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
export const SAMPLE_MALICIOUS_URLS = [
  'http://198.51.100.45/malware.exe',
  'http://c2.malicious.io/beacon',
  'http://update-system-secure.biz/payload.sh'
];

export async function syncUrlhausThreats(options = {}) {
  await ensureVigilanteConfig();
  const ctiDir = getVigilanteCtiDir();
  const cacheFile = path.join(ctiDir, 'urlhaus_urls.json');
  const feed = 'abuse.ch URLhaus';

  let urls = [];
  let dataSource = null;
  const cached = options.forceRefresh
    ? []
    : sanitizeCachedUrls(await readBoundedJsonCache(cacheFile, { maxBytes: MAX_URLHAUS_CACHE_BYTES }))
      .filter(u => !SAMPLE_MALICIOUS_URLS.includes(u));
  if (cached.length > 0) {
    urls = cached;
    dataSource = 'cache';
  } else {
    try {
      const text = await fetchTextCapped('https://urlhaus.abuse.ch/downloads/json_recent/', 10000, 32 * 1024 * 1024);
      if (text) {
        const data = JSON.parse(text);
        const fetched = sanitizeCachedUrls(Object.values(data).flatMap(item => Array.isArray(item) ? item.map(u => u?.url) : []));
        if (fetched.length > 0) {
          urls = fetched;
          dataSource = 'remote';
          logger.info('CTI', `Synchronized ${urls.length} malicious URLs from abuse.ch URLhaus`);
          await writeFileAtomic0600(cacheFile, JSON.stringify(urls, null, 2));
        }
      }
    } catch (err) {
      logger.warn('CTI', `URLhaus remote sync offline: ${err.message}`);
    }
    if (!dataSource) {
      const stale = sanitizeCachedUrls(await readBoundedJsonCache(
        cacheFile, { maxBytes: MAX_URLHAUS_CACHE_BYTES, allowStale: true }))
        .filter(u => !SAMPLE_MALICIOUS_URLS.includes(u));
      if (stale.length > 0) {
        urls = stale;
        dataSource = 'stale-cache';
      } else {
        urls = [...SAMPLE_MALICIOUS_URLS];
        dataSource = 'sample';
      }
    }
  }

  const synthetic = dataSource === 'sample';
  const source = synthetic ? 'sample indicators (offline fallback, not abuse.ch URLhaus)' : feed;
  const indicatorObjects = urls.map(u => ({
    url: u, indicator: u, type: 'MALICIOUS_URL', source, synthetic, sample: synthetic
  }));

  return {
    source,
    feed,
    dataSource,
    synthetic,
    sampleCount: synthetic ? urls.length : 0,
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
export const MAX_CTI_MATCH_INPUTS = 10000;
const MAX_CTI_MATCH_INPUT_CHARS = 2048;

function normalizeUrlForMatch(value) {
  try {
    const u = new URL(value);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    u.hash = '';
    return { href: u.href, host: u.hostname.toLowerCase() };
  } catch {
    return null;
  }
}

/**
 * FG-14 URL matching: exact normalized URL, or exact host equality
 * with a listed URL's host. The previous substring test either way
 * (u.includes(str) || str.includes(u)) matched fragments and
 * superstrings — false positives over up to 100k URLs.
 * @returns {{url: string, matchType: 'exact-url'|'host'}|null}
 */
export function buildUrlMatchIndex(urlList) {
  const byHref = new Map();
  const byHost = new Map();
  for (const u of urlList || []) {
    const listed = normalizeUrlForMatch(u);
    if (!listed) continue;
    if (!byHref.has(listed.href)) byHref.set(listed.href, u);
    if (!byHost.has(listed.host)) byHost.set(listed.host, u);
  }
  return { byHref, byHost };
}

export function matchUrlIndicator(input, urlListOrIndex) {
  const str = String(input || '').trim();
  if (!str || str.length > MAX_CTI_MATCH_INPUT_CHARS) return null;
  const index = Array.isArray(urlListOrIndex)
    ? buildUrlMatchIndex(urlListOrIndex) : urlListOrIndex;
  if (!index) return null;
  const parsed = normalizeUrlForMatch(str);
  const inputHost = parsed ? parsed.host : (/^[a-z0-9.-]+$/i.test(str) ? str.toLowerCase() : null);
  if (parsed && index.byHref.has(parsed.href)) {
    return { url: index.byHref.get(parsed.href), matchType: 'exact-url' };
  }
  if (inputHost && index.byHost.has(inputHost)) {
    return { url: index.byHost.get(inputHost), matchType: 'host' };
  }
  return null;
}

export async function matchCtiIndicators(indicatorsInput = [], options = {}) {
  const feodoResult = await syncFeodoTrackerC2(options);
  const urlhausResult = await syncUrlhausThreats(options);

  const feodoIps = new Set(feodoResult.ips || feodoResult.indicators.map(i => i.ip));
  const domainSet = new Set(SAMPLE_MALICIOUS_DOMAINS.map(d => d.toLowerCase()));
  const urlList = urlhausResult.urls || urlhausResult.indicators.map(i => i.url);
  const urlIndex = buildUrlMatchIndex(urlList);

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
  // FG-14 input caps: unbounded lists were O(n*m) against the URL set.
  const truncated = targetList.length > MAX_CTI_MATCH_INPUTS;
  if (truncated) targetList = targetList.slice(0, MAX_CTI_MATCH_INPUTS);

  const matches = [];

  for (const item of targetList) {
    const str = String(item).trim();
    if (!str || str.length > MAX_CTI_MATCH_INPUT_CHARS) continue;

    if (feodoIps.has(str)) {
      matches.push({
        indicator: str,
        value: str,
        type: 'C2_IP',
        source: feodoResult.source,
        synthetic: feodoResult.synthetic === true,
        sample: feodoResult.synthetic === true,
        threat: 'Active Botnet Command & Control (C2) Node',
        severity: 'CRITICAL'
      });
      continue;
    }

    // Sample domains are permanent fixtures, not a synced feed: exact
    // match only, always flagged synthetic/sample (FG-14).
    if (domainSet.has(str.toLowerCase())) {
      matches.push({
        indicator: str,
        value: str,
        type: 'MALICIOUS_DOMAIN',
        source: 'sample indicators (built-in fixture, not a synced feed)',
        synthetic: true,
        sample: true,
        threat: 'Known Malicious Infrastructure / Exfiltration Endpoint',
        severity: 'HIGH'
      });
      continue;
    }

    const urlHit = matchUrlIndicator(str, urlIndex);
    if (urlHit) {
      matches.push({
        indicator: str,
        value: urlHit.url,
        matchType: urlHit.matchType,
        type: 'MALICIOUS_URL',
        source: urlhausResult.source,
        synthetic: urlhausResult.synthetic === true,
        sample: urlhausResult.synthetic === true,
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

  matches.hasMatches = matches.length > 0;
  matches.matchesCount = matches.length;
  matches.matches = matches;
  matches.checkedAt = new Date().toISOString();
  matches.truncated = truncated;
  matches.dataSources = {
    feodo: feodoResult.dataSource,
    urlhaus: urlhausResult.dataSource
  };

  return matches;
}

// R34: the ET Open ruleset is ~25MB today, so the download cap must exceed
// it — 32 MiB leaves headroom while still bounding a runaway or hostile
// response. Feodo/URLhaus pass their own caps to fetchTextCapped.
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
// FG-13 decision (documented): there is no default pin (ET publishes no
// SHA-256 and the ruleset changes), so an UNPINNED remote ruleset is
// restricted: `pass` rules (whitelist traffic) and `var` definitions
// (redefine HOME_NET etc.) are rejected. alert/drop/reject/sdrop/log
// cannot whitelist. An operator-pinned ruleset (hash vetted out of
// band) may contain pass/var. Operators who need pass rules unpinned
// must pin -- that is the honest trade, not a silent allowance.
const PASS_RULE_RE = /^pass\s/i;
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
export function validateSuricataRulesContent(content, { allowPassAndVar = false } = {}) {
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
    if (VAR_LINE_RE.test(trimmed)) {
      if (!allowPassAndVar) badLines.push(startLine);
      continue;
    }
    if (PASS_RULE_RE.test(trimmed) && !allowPassAndVar) {
      badLines.push(startLine);
      continue;
    }
    if (RULE_LINE_RE.test(trimmed)) continue;
    badLines.push(startLine);
  }
  return badLines;
}

export const ET_OPEN_RULES_URL = 'https://rules.emergingthreats.net/open/suricata-7.0.0/emerging-all.rules';
export const ET_RULES_SHA256_ENV = 'VIGILANTE_ET_RULES_SHA256';
const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;

/**
 * Verify ruleset content against an optional operator-pinned SHA-256
 * (R34 residual). ET Open publishes no SHA-256 for emerging-all.rules
 * (only MD5 files for the tar/zip archives, same-origin), so there is
 * no upstream checksum to check by default — an operator who has
 * vetted a ruleset out of band can pin its hash via
 * options.expectedSha256 or $VIGILANTE_ET_RULES_SHA256 and any
 * mismatch (or a malformed pin) fails closed to the baseline.
 * Pure: no I/O, safe to unit-test.
 * @param {string|Buffer} content
 * @param {string|null|undefined} expected Pin; empty/null = not configured
 * @returns {{configured: boolean, validFormat: boolean, matched: boolean|null,
 *   sha256: string|null, expectedSha256: string|null, error: string|null}}
 */
export function verifyRulesSha256(content, expected) {
  const sha256 = (typeof content === 'string' || Buffer.isBuffer(content))
    ? crypto.createHash('sha256').update(content).digest('hex')
    : null;
  if (expected === undefined || expected === null || String(expected).trim() === '') {
    return { configured: false, validFormat: true, matched: null, sha256, expectedSha256: null, error: null };
  }
  const pin = String(expected).trim().toLowerCase();
  if (!SHA256_HEX_RE.test(pin)) {
    return { configured: true, validFormat: false, matched: false, sha256, expectedSha256: null, error: 'Pinned ET rules SHA-256 is malformed (expected 64 hex characters); refusing remote ruleset' };
  }
  const matched = sha256 !== null
    && crypto.timingSafeEqual(Buffer.from(sha256, 'hex'), Buffer.from(pin, 'hex'));
  return {
    configured: true,
    validFormat: true,
    matched,
    sha256,
    expectedSha256: pin,
    error: matched ? null : 'Downloaded ET ruleset SHA-256 does not match the pinned hash; refusing remote ruleset'
  };
}

/**
 * Download or update Emerging Threats (ET Open) rules for Suricata.
 *
 * Operator pin workflow (#86 affordance; the FG-13 no-default-pin
 * decision above stands — ET publishes no stable hash, so a shipped
 * pin would break on their next publish):
 *   1. Run an update unpinned (or read getSuricataRulesStatus()) and
 *      note `remoteSha256` — the hash of exactly what was downloaded —
 *      or `sha256`, the hash of what is currently on disk.
 *   2. Vet that ruleset out of band.
 *   3. Pin it: set $VIGILANTE_ET_RULES_SHA256=<hash> (or pass
 *      options.expectedSha256). Later updates whose download does not
 *      match the pin are refused and fall back to baseline/last-good;
 *      a matching pin also unlocks pass/var rules (FG-13).
 *   4. When ET republishes, the mismatch error and the new
 *      `remoteSha256` in the result/provenance are the signal to
 *      re-vet and re-pin — never auto-accept the new hash.
 * @param {Object} [options]
 * @param {string} [options.expectedSha256] Optional pinned SHA-256 of the
 *   remote ruleset (else $VIGILANTE_ET_RULES_SHA256); mismatch or a
 *   malformed pin fails closed to the baseline ruleset.
 * @returns {Promise<Object>} Includes `sha256` (hash of the ruleset
 *   written to disk), `remoteSha256` (hash of the downloaded remote
 *   ruleset, or null when no download happened/was readable — never
 *   fabricated), and `expectedSha256` (the configured pin, or null).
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
  let error = null;
  let fetchedAt = null;
  let remoteSha256 = null;
  // Optional operator pin (see verifyRulesSha256). A malformed pin
  // fails closed before any download: a typo'd pin must never silently
  // degrade to "no pin".
  const pin = options.expectedSha256 ?? process.env[ET_RULES_SHA256_ENV];
  const pinCheck = verifyRulesSha256('', pin);
  const pinConfigured = pinCheck.configured;
  let pinMatched = null;
  let attemptedRemote = false;
  if (pinConfigured && !pinCheck.validFormat) {
    pinMatched = false;
    error = pinCheck.error;
    logger.warn('CTI', `${error}; using baseline rule set`);
  } else {
    try {
      // R34: capped download (the old unbounded resp.text() read the
      // whole body) + structural validation + optional pinned-hash
      // check before anything is written to disk. A bad, oversized, or
      // pin-mismatched payload falls back to the baseline instead of
      // landing an unvetted ruleset; the mismatched remote content is
      // never written. Timeout 10000ms: a ~25MB ruleset cannot arrive
      // inside the old 2.5s on most links.
      attemptedRemote = true;
      const text = await fetchTextCapped(ET_OPEN_RULES_URL, 10000, MAX_SURICATA_RULES_BYTES);
      if (text && text.length > 1000) {
        fetchedAt = new Date().toISOString();
        const verification = verifyRulesSha256(text, pin);
        remoteSha256 = verification.sha256;
        pinMatched = verification.matched;
        const badLines = validateSuricataRulesContent(text, {
          allowPassAndVar: pinConfigured && verification.matched === true
        });
        if (pinConfigured && !verification.matched) {
          error = verification.error;
          logger.warn('CTI', `${error} (remote sha256 ${remoteSha256}); using baseline rule set`);
        } else if (badLines.length === 0) {
          ruleContent = text;
          source = 'remote';
          validated = true;
          status = 'synced';
          logger.info('CTI', `Updated Suricata signatures (${(text.length / 1024).toFixed(1)} KB)`);
        } else {
          error = `ET ruleset failed structural validation (${badLines.length} bad lines, first: ${badLines.slice(0, 5).join(',')})`;
          logger.warn('CTI', `${error}; using baseline rule set`);
        }
      } else {
        error = 'ET rules download failed, was oversized, or was implausibly small; using baseline rule set';
        logger.warn('CTI', error);
      }
    } catch (err) {
      error = `Remote ET Open rules download failed: ${err.message}`;
      logger.warn('CTI', `${error}; using baseline rule set`);
    }
  }

  // FG-13 keep-last-good: a failed/rejected download previously
  // overwrote the last good full ruleset with the 4-rule baseline. If
  // the existing file is a previously validated remote ruleset (its
  // provenance says source:'remote' and the hash still matches), keep
  // it and report source:'last-good' instead of downgrading.
  let keptLastGood = false;
  if (source === 'baseline') {
    try {
      const prevProvenance = JSON.parse(await fs.readFile(`${rulesFile}.provenance.json`, 'utf8'));
      const prevContent = await fs.readFile(rulesFile, 'utf8');
      const prevSha = crypto.createHash('sha256').update(prevContent).digest('hex');
      if ((prevProvenance?.source === 'remote' || prevProvenance?.source === 'last-good') && prevProvenance?.validated === true
          && prevProvenance?.sha256 === prevSha && prevContent.length > 1000) {
        ruleContent = prevContent;
        source = 'last-good';
        validated = true;
        keptLastGood = true;
        logger.warn('CTI', 'Keeping last-good ET ruleset instead of downgrading to baseline');
      }
    } catch {
      // No usable last-good ruleset; baseline it is.
    }
  }

  await writeFileAtomic0600(rulesFile, ruleContent);
  // R34 integrity record: pin the SHA-256 of what was validated/written
  // in a sidecar for later audit, plus a provenance JSON recording where
  // the written ruleset came from and how the pin check went. On a
  // rejected remote payload, remoteSha256 records what was refused.
  // FG-13: sidecar write errors are surfaced on the result, not
  // swallowed while claiming provenance.
  const rulesSha256 = crypto.createHash('sha256').update(ruleContent).digest('hex');
  const sizeBytes = Buffer.byteLength(ruleContent, 'utf8');
  let sha256SidecarError = null;
  try {
    await writeFileAtomic0600(`${rulesFile}.sha256`, `${rulesSha256}  suricata-et-open.rules\n`);
  } catch (err) {
    sha256SidecarError = err.message;
    logger.warn('CTI', `Could not write ET rules sha256 sidecar: ${err.message}`);
  }
  const provenance = {
    source,
    sourceUrl: source === 'remote' ? ET_OPEN_RULES_URL : null,
    attemptedSourceUrl: attemptedRemote ? ET_OPEN_RULES_URL : null,
    fetchedAt,
    writtenAt: new Date().toISOString(),
    sha256: rulesSha256,
    remoteSha256,
    bytes: sizeBytes,
    validated,
    status,
    pinConfigured,
    pinMatched,
    expectedSha256: pinCheck.expectedSha256,
    error
  };
  provenance.keptLastGood = keptLastGood;
  provenance.sha256SidecarError = sha256SidecarError;
  const provenanceFile = `${rulesFile}.provenance.json`;
  let provenanceError = null;
  try {
    await writeFileAtomic0600(provenanceFile, `${JSON.stringify(provenance, null, 2)}\n`);
  } catch (err) {
    provenanceError = err.message;
    logger.warn('CTI', `Could not write ET rules provenance sidecar: ${err.message}`);
  }

  // Count rules
  const ruleLines = ruleContent.split('\n').filter(l => /^(alert|drop|pass|reject|sdrop|log)\s/.test(l.trim()));

  return {
    filePath: rulesFile,
    rulesPath: rulesFile,
    ruleCount: ruleLines.length > 0 ? ruleLines.length : 4,
    sizeBytes,
    updatedAt: provenance.writtenAt,
    status,
    source,
    sourceUrl: provenance.sourceUrl,
    fetchedAt,
    validated,
    sha256: rulesSha256,
    // #86 affordance: surface what was downloaded and what pin was in
    // force, not just what landed on disk, so an operator can pin
    // exactly the ruleset they vetted (see pin workflow above).
    // remoteSha256 is null when nothing was downloaded — honest, not
    // a copy of the on-disk hash.
    remoteSha256,
    expectedSha256: pinCheck.expectedSha256,
    pinConfigured,
    pinMatched,
    keptLastGood,
    sha256SidecarError,
    provenanceError,
    error,
    provenanceFile
  };
}

/**
 * Report the current on-disk ET ruleset status without downloading
 * anything (#86 affordance): the SHA-256 of the rules file as it
 * exists right now, plus the provenance recorded when it was written
 * (source, remoteSha256 of the download it came from, pin state), so
 * an operator can see exactly which hash to pin via
 * $VIGILANTE_ET_RULES_SHA256 after vetting (pin workflow documented
 * on updateSuricataRules). Honest absence: when no ruleset has been
 * downloaded/written, `present` is false and every hash is null —
 * never a fabricated or baseline-substituted value. A rules file
 * whose bytes no longer match its provenance hash is reported as
 * such (`hashMatchesProvenance: false`), not silently trusted.
 * @returns {Promise<Object>}
 */
export async function getSuricataRulesStatus() {
  const ctiDir = getVigilanteCtiDir();
  const rulesFile = path.join(ctiDir, 'suricata-et-open.rules');
  const provenanceFile = `${rulesFile}.provenance.json`;
  const status = {
    present: false,
    filePath: rulesFile,
    provenanceFile,
    source: null,
    status: null,
    validated: null,
    sha256: null,
    provenanceSha256: null,
    hashMatchesProvenance: null,
    remoteSha256: null,
    expectedSha256: null,
    pinConfigured: null,
    pinMatched: null,
    pinEnvVar: ET_RULES_SHA256_ENV,
    fetchedAt: null,
    writtenAt: null,
    sizeBytes: null,
    error: null
  };
  let content = null;
  try {
    content = await fs.readFile(rulesFile, 'utf8');
  } catch (err) {
    if (err.code !== 'ENOENT') status.error = `Could not read ET ruleset: ${err.message}`;
    return status;
  }
  status.present = true;
  status.sha256 = crypto.createHash('sha256').update(content).digest('hex');
  status.sizeBytes = Buffer.byteLength(content, 'utf8');
  try {
    const provenance = JSON.parse(await fs.readFile(provenanceFile, 'utf8'));
    status.source = provenance.source ?? null;
    status.status = provenance.status ?? null;
    status.validated = provenance.validated ?? null;
    status.provenanceSha256 = provenance.sha256 ?? null;
    status.hashMatchesProvenance = status.provenanceSha256 !== null
      ? status.provenanceSha256 === status.sha256
      : null;
    status.remoteSha256 = provenance.remoteSha256 ?? null;
    status.expectedSha256 = provenance.expectedSha256 ?? null;
    status.pinConfigured = provenance.pinConfigured ?? null;
    status.pinMatched = provenance.pinMatched ?? null;
    status.fetchedAt = provenance.fetchedAt ?? null;
    status.writtenAt = provenance.writtenAt ?? null;
    if (provenance.error) status.error = provenance.error;
  } catch (err) {
    // Rules exist but provenance is missing/corrupt: report the real
    // on-disk hash and say provenance is unavailable — do not invent
    // a source or pin state.
    if (err.code !== 'ENOENT') {
      status.error = `ET rules provenance unreadable: ${err.message}`;
    }
  }
  return status;
}
