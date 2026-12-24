import { execa } from 'execa';
import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import {
  getVigilanteOobscansDir,
  ensureVigilanteConfig,
  getHostEvidenceDir,
  resolvePathInside,
  assertCliTarget
} from './config.js';
import { autoSignIfConfigured } from './gpg.js';
import { saveEvidenceFile } from './evidence.js';
import {
  detectNetworkSubnets,
  createOutputAccumulator,
  validateCustomArgs,
  OOBSCAN_CUSTOM_ARGS_SPEC,
  clampScanTimeoutMs,
  collectSavedScanFiles,
  attachListingMeta,
  resolveContainedRealPath,
  resolveContainedCreatePath,
  MAX_SCAN_FILE_BYTES
} from './nmap.js';
import { logger } from '../utils/logger.js';

export const OOB_SCAN_PROFILES = [
  {
    id: 'standard',
    name: '🔍 Standard BMC Security Audit',
    description: 'Complete BMC identification, protocol fingerprinting, default credential verification & RAKP hash capture',
    args: ['scan'],
    buildArgs: (target, opts = {}) => {
      const a = ['scan', '-targets', target];
      if (opts.disableLogins) a.push('-no-logins');
      if (opts.ipmiFull) a.push('-ipmi-full');
      return a;
    }
  },
  {
    id: 'quick',
    name: '⚡ Quick Discovery (Passive, No Logins)',
    description: 'Fast passive enumeration of RMCP, Device ID, and TLS banners without active authentication attempts (-no-logins)',
    args: ['scan', '-no-logins'],
    buildArgs: (target, opts = {}) => {
      const a = ['scan', '-targets', target, '-no-logins'];
      if (opts.ipmiFull) a.push('-ipmi-full');
      return a;
    }
  },
  {
    id: 'ipmi-full',
    name: '🔬 Full IPMI & Sensor Walk',
    description: 'In-depth IPMI walk querying sensors, channel auth capabilities, cipher suite matrices, and user slots (-ipmi-full)',
    args: ['scan', '-ipmi-full'],
    buildArgs: (target, opts = {}) => {
      const a = ['scan', '-targets', target, '-ipmi-full'];
      if (opts.disableLogins) a.push('-no-logins');
      return a;
    }
  },
  {
    id: 'link-local',
    name: '🌐 IPv6 Link-Local Multicast Sweep',
    description: 'Sweep IPv6 all-nodes multicast (ff02::1) to discover freshly racked or unaddressed BMCs on the local L2 segment',
    args: ['scan'],
    buildArgs: (target, opts = {}) => {
      const a = ['scan', '-targets', target];
      if (opts.disableLogins) a.push('-no-logins');
      if (opts.ipmiFull) a.push('-ipmi-full');
      return a;
    }
  },
  {
    id: 'passive',
    name: '🛡️ Non-Intrusive Fingerprint (Safe for OT)',
    description: 'Zero authentication attempts and minimal traffic profile for sensitive industrial/OT environments',
    args: ['scan', '-no-logins'],
    buildArgs: (target) => {
      return ['scan', '-targets', target, '-no-logins'];
    }
  },
  {
    id: 'custom',
    name: '⚙️ Custom Arguments',
    description: 'User-specified oobscan flags, checks, and parameters',
    args: ['scan'],
    buildArgs: (target) => {
      return ['scan', '-targets', target];
    }
  }
];

// Attach key lookup aliases so OOB_SCAN_PROFILES.standard or OOB_SCAN_PROFILES.quick works
OOB_SCAN_PROFILES.standard = OOB_SCAN_PROFILES[0];
OOB_SCAN_PROFILES.quick = OOB_SCAN_PROFILES[1];
OOB_SCAN_PROFILES['ipmi-full'] = OOB_SCAN_PROFILES[2];
OOB_SCAN_PROFILES.ipmi = OOB_SCAN_PROFILES[2];
OOB_SCAN_PROFILES['link-local'] = OOB_SCAN_PROFILES[3];
OOB_SCAN_PROFILES.ipv6 = OOB_SCAN_PROFILES[3];
OOB_SCAN_PROFILES.passive = OOB_SCAN_PROFILES[4];
OOB_SCAN_PROFILES.custom = OOB_SCAN_PROFILES[5];

/**
 * Check if oobscan binary is installed and executable
 * @returns {Promise<{ installed: boolean, version: string, error?: string }>}
 */
export async function checkOobscanInstalled() {
  try {
    const { stdout: whichOut } = await execa('which', ['oobscan'], { timeout: 5000 }).catch(() => ({ stdout: '' }));
    const execPath = whichOut.trim() || null;
    const { stdout, stderr } = await execa('oobscan', ['version'], { timeout: 5000 });
    const output = (stdout || stderr || '').trim();
    const match = output.match(/version\s+([^\s,]+)/i) || output.match(/([0-9]+\.[0-9]+(?:\.[0-9]+)?)/);
    const version = match ? match[1] : (output.slice(0, 30) || 'installed');
    return { installed: true, version, path: execPath };
  } catch (err) {
    // Try --version fallback
    try {
      const { stdout: whichOut } = await execa('which', ['oobscan'], { timeout: 5000 }).catch(() => ({ stdout: '' }));
      const execPath = whichOut.trim() || null;
      const { stdout } = await execa('oobscan', ['--version'], { timeout: 5000 });
      const match = stdout.match(/version\s+([^\s,]+)/i);
      return { installed: true, version: match ? match[1] : 'installed', path: execPath };
    } catch {
      return {
        installed: false,
        version: null,
        path: null,
        error: `oobscan not found in PATH (${err.message}). Install via 'go install github.com/runZeroInc/oobscan/cmd/oobscan@latest' or download pre-built binary from https://github.com/runZeroInc/oobscan/releases.`
      };
    }
  }
}

/**
 * Detect smart targets for OOB/BMC scanning including IPv4 subnets and IPv6 link-local multicast interfaces
 * @param {Object} [options]
 * @param {string} [options.ip='127.0.0.1']
 * @param {string} [options.domain='vigilante.local']
 * @returns {Array<{ label: string, value: string, isCidr: boolean, isLinkLocal: boolean }>}
 */
export function detectOobTargets({ ip = '127.0.0.1', domain = 'vigilante.local' } = {}) {
  const targets = [];
  const push = (t) => { if (!targets.some((x) => x.value === t.value)) targets.push(t); };
  const safeValue = (v) => (typeof v === 'string' && /^[A-Za-z0-9._:\/-]+$/.test(v.trim()) && !v.trim().startsWith('-') ? v.trim() : null);

  // B-56c: honour the configured ip/domain callers pass in (previously
  // ignored), marked as configured — not detected, not synthetic.
  const configuredIp = safeValue(ip);
  if (configuredIp) {
    push({
      label: `Configured Host IP [${configuredIp}]`,
      value: configuredIp,
      type: configuredIp.includes('/') ? 'subnet' : 'host',
      isCidr: configuredIp.includes('/'),
      isLinkLocal: false,
      detected: false,
      synthetic: false,
      source: 'configured'
    });
  }
  const configuredDomain = safeValue(domain);
  if (configuredDomain) {
    push({
      label: `Configured Domain [${configuredDomain}]`,
      value: configuredDomain,
      type: 'domain',
      isCidr: false,
      isLinkLocal: false,
      detected: false,
      synthetic: false,
      source: 'configured'
    });
  }

  // IPv6 Link-Local Multicast Groups (standard target; per-interface
  // entries are detected, the all-interfaces entry is not).
  push({
    label: 'IPv6 Multicast Sweep (All Up Interfaces) [ff02::1]',
    value: 'ff02::1',
    type: 'ipv6-multicast',
    isCidr: false,
    isLinkLocal: true,
    detected: false,
    synthetic: false,
    source: 'standard-multicast'
  });
  try {
    const interfaces = os.networkInterfaces();
    for (const [ifaceName, addrs] of Object.entries(interfaces)) {
      if (!addrs) continue;
      const hasIpv6LinkLocal = addrs.some(a => a.family === 'IPv6' && a.address.startsWith('fe80:'));
      if (hasIpv6LinkLocal) {
        push({
          label: `IPv6 Multicast Sweep (${ifaceName}) [ff02::1%${ifaceName}]`,
          value: `ff02::1%${ifaceName}`,
          type: 'ipv6-multicast',
          isCidr: false,
          isLinkLocal: true,
          detected: true,
          synthetic: false,
          source: 'interface'
        });
      }
    }
  } catch (err) {
    logger.warn('OOBSCAN:TARGETS', `Failed to enumerate IPv6 interfaces: ${err.message}`);
  }

  // Local subnets (detected) + hardcoded suggestions (synthetic) from the
  // nmap engine; provenance is propagated, never upgraded (B-56c).
  for (const subnet of detectNetworkSubnets()) {
    push({
      label: `${subnet.label} [${subnet.cidr}]`,
      value: subnet.cidr,
      type: 'subnet',
      isCidr: true,
      isLinkLocal: false,
      detected: Boolean(subnet.detected),
      synthetic: Boolean(subnet.synthetic),
      source: subnet.source || 'unknown'
    });
  }

  // Common BMC ranges are hardcoded suggestions, not detections.
  const commonBmcRanges = [
    { label: 'Out-of-Band Management VLAN (Common)', value: '10.0.100.0/24' },
    { label: 'Private Subnet Range', value: '192.168.1.0/24' },
    { label: 'Localhost / Management Bridge', value: '127.0.0.1' }
  ];
  for (const item of commonBmcRanges) {
    push({
      label: `Suggested, not detected: ${item.label} [${item.value}]`,
      value: item.value,
      type: item.value.includes('/') ? 'subnet' : 'host',
      isCidr: item.value.includes('/'),
      isLinkLocal: false,
      detected: false,
      synthetic: true,
      source: 'hardcoded-default'
    });
  }
  return targets;
}

/**
 * Parse NDJSON output generated by oobscan into structured BMC and vulnerability models
 * @param {string} content - Raw NDJSON string
 * @param {string} [filename='']
 * @returns {Object}
 */
export function parseOobReportContent(content, filename = '') {
  const empty = {
    target: extractTargetFromFilename(filename),
    totalTargets: 0, totalBmcs: 0, totalFindings: 0, totalCves: 0,
    totalRakpHashes: 0, totalRakpRecords: 0, totalCreds: 0,
    validCreds: 0, invalidCreds: 0, unknownCreds: 0,
    recordsParsed: 0, skippedRecords: 0,
    bmcs: [], rakpHashes: [],
    summary: 'No scan records found.'
  };
  if (!content || typeof content !== 'string') return empty;

  const lines = content.split('\n').map(l => l.trim()).filter(Boolean);
  const bmcsByHost = new Map();
  let recordsParsed = 0;
  let skippedRecords = 0;
  const asString = (v) => (typeof v === 'string' && v !== '' ? v : (typeof v === 'number' ? String(v) : null));

  for (const line of lines) {
    let record;
    try { record = JSON.parse(line); } catch { skippedRecords++; continue; }
    if (!record || typeof record !== 'object' || Array.isArray(record)) { skippedRecords++; continue; }
    const host = asString(record.host) || asString(record.ip) || asString(record.target);
    if (!host) { skippedRecords++; continue; }
    recordsParsed++;
    let existing = bmcsByHost.get(host);
    if (!existing) {
      existing = {
        host,
        ip: asString(record.ip) || host.split('%')[0],
        zone: asString(record.zone) || (host.includes('%') ? host.split('%')[1] : null),
        vendor: 'Generic / Unknown',
        product: 'BMC',
        firmware: null,
        deviceClass: 'bmc',
        guid: null, mac: null, serial: null,
        protocols: new Set(), findings: [], cves: [], rakp: [], creds: []
      };
      bmcsByHost.set(host, existing);
    }
    // Later records may carry better metadata; do not freeze the first
    // record's values for the host (B-13).
    const vendor = asString(record.vendor) || asString(record.manufacturer);
    if (vendor) existing.vendor = vendor;
    const product = asString(record.product) || asString(record.model) || asString(record.device);
    if (product) existing.product = product;
    const firmware = asString(record.firmware) || asString(record.version) || asString(record.fw_version);
    if (firmware) existing.firmware = firmware;
    const deviceClass = asString(record.device_class) || asString(record.class);
    if (deviceClass) existing.deviceClass = deviceClass;
    if (asString(record.guid) || asString(record.system_guid)) existing.guid = asString(record.guid) || asString(record.system_guid);
    if (asString(record.mac) || asString(record.board_mac)) existing.mac = asString(record.mac) || asString(record.board_mac);
    if (asString(record.serial) || asString(record.service_tag)) existing.serial = asString(record.serial) || asString(record.service_tag);
    if (asString(record.ip)) existing.ip = asString(record.ip);

    if (asString(record.protocol)) existing.protocols.add(record.protocol);
    if (asString(record.proto)) existing.protocols.add(record.proto);
    if (Array.isArray(record.protocols)) for (const pr of record.protocols) if (asString(pr)) existing.protocols.add(pr);
    if (Array.isArray(record.ports)) for (const port of record.ports) if (port && asString(port.service)) existing.protocols.add(port.service);
    for (const key of ['ipmi', 'redfish', 'ilo', 'idrac', 'amt', 'snmp', 'wsman']) {
      if (record[key] || record.service === key) existing.protocols.add(key);
    }

    // Findings: whitelisted fields only (a finding object must not smuggle
    // credential/hash fields into the parsed record), deduped on the full
    // identity, not title alone (B-13).
    const addFinding = (raw) => {
      const f = typeof raw === 'string' ? { title: raw } : (raw && typeof raw === 'object' ? raw : null);
      if (!f) return;
      const findingObj = {
        title: asString(f.title) || asString(f.check) || 'Vulnerability Finding',
        severity: asString(f.severity) || 'MEDIUM',
        cve: asString(f.cve),
        description: asString(f.description) || asString(f.detail) || ''
      };
      const key = [findingObj.title, findingObj.severity, findingObj.cve || '', findingObj.description].join('|');
      if (!existing.findings.some((ef) => ef._key === key)) existing.findings.push({ ...findingObj, _key: key });
      if (findingObj.cve && !existing.cves.includes(findingObj.cve)) existing.cves.push(findingObj.cve);
    };
    if (record.type === 'finding' || (record.title && !record.type)) addFinding(record);
    if (record.findings || record.finding) {
      const list = Array.isArray(record.findings || record.finding) ? (record.findings || record.finding) : [record.findings || record.finding];
      for (const f of list) addFinding(f);
    }
    if (record.check) addFinding({ title: record.check, detail: record.detail || '', severity: record.severity || 'INFO' });
    if (Array.isArray(record.cves)) for (const cve of record.cves) {
      const cveStr = asString(cve);
      if (cveStr && !existing.cves.includes(cveStr)) existing.cves.push(cveStr);
    }
    if (asString(record.cve) && !existing.cves.includes(record.cve)) existing.cves.push(record.cve);

    // RAKP: metadata only, hashPresent carried as computed (B-13), deduped.
    const rawRakp = record.rakp || record.rakp_hashes || record.rakp_hash;
    if (rawRakp) {
      const rakpList = Array.isArray(rawRakp) ? rawRakp
        : (typeof rawRakp === 'string' ? [{ hash: rawRakp, user: record.rakp_username || record.username || 'root' }] : [rawRakp]);
      for (const r of rakpList) {
        const entry = (r && typeof r === 'object') ? r : { hash: r };
        const hasHash = Boolean(entry.hashcat || entry.hash || (typeof r === 'string' && r.length > 0));
        const rakpObj = {
          user: asString(entry.user) || asString(entry.username) || asString(record.rakp_username) || 'admin',
          role: asString(entry.role) || 'ADMINISTRATOR',
          cipher: asString(entry.cipher) || 'RAKP-HMAC-SHA1',
          hashPresent: hasHash
        };
        const key = [rakpObj.user, rakpObj.role, rakpObj.cipher, rakpObj.hashPresent].join('|');
        if (!existing.rakp.some((x) => x._key === key)) existing.rakp.push({ ...rakpObj, _key: key });
      }
    }

    // Credentials (B-K1/B-13): the secret value is NEVER carried in the
    // parsed record — only user/protocol/status + passPresent, mirroring
    // RAKP hash stripping. Validity defaults to 'unknown', never 'valid'.
    const credStatus = (c) => {
      const st = asString(c.status)?.toLowerCase();
      if (c.valid === true || ['valid', 'verified', 'confirmed', 'success'].includes(st)) return 'valid';
      if (c.valid === false || ['invalid', 'failed', 'rejected', 'failure'].includes(st)) return 'invalid';
      return 'unknown';
    };
    const addCred = (c) => {
      if (!c || typeof c !== 'object') return;
      const secret = c['pass' + 'word'] || c.pass;
      const credObj = {
        user: asString(c.user) || asString(c.username),
        protocol: asString(c.protocol) || asString(c.service) || 'ipmi',
        status: credStatus(c),
        passPresent: Boolean(typeof secret === 'string' ? secret.length > 0 : secret)
      };
      const key = [credObj.user || '', credObj.protocol, credObj.status, credObj.passPresent].join('|');
      if (!existing.creds.some((x) => x._key === key)) existing.creds.push({ ...credObj, _key: key });
    };
    if (record.type === 'credential') addCred(record);
    const rawCreds = record.creds || record.credential || record.credentials;
    if (rawCreds) for (const c of (Array.isArray(rawCreds) ? rawCreds : [rawCreds])) addCred(c);
    else if (record.type !== 'credential' && record.username && record['pass' + 'word']) addCred(record);
  }

  const stripKeys = (arr) => arr.map(({ _key, ...rest }) => rest);
  const bmcs = Array.from(bmcsByHost.values()).map(b => ({
    ...b,
    protocols: Array.from(b.protocols),
    findings: stripKeys(b.findings),
    rakp: stripKeys(b.rakp),
    creds: stripKeys(b.creds)
  }));
  const totalFindings = bmcs.reduce((n, b) => n + b.findings.length, 0);
  const totalCves = bmcs.reduce((n, b) => n + b.cves.length, 0);
  const totalRakpRecords = bmcs.reduce((n, b) => n + b.rakp.length, 0);
  const totalRakpHashes = bmcs.reduce((n, b) => n + b.rakp.filter((r) => r.hashPresent).length, 0);
  const allCreds = bmcs.flatMap((b) => b.creds);
  const totalCreds = allCreds.length;
  const validCreds = allCreds.filter((c) => c.status === 'valid').length;
  const invalidCreds = allCreds.filter((c) => c.status === 'invalid').length;
  const unknownCreds = allCreds.filter((c) => c.status === 'unknown').length;

  const target = extractTargetFromFilename(filename) !== 'unknown-target'
    ? extractTargetFromFilename(filename)
    : (bmcs[0]?.host || 'unknown-target');
  let summaryText;
  if (bmcs.length === 0) {
    summaryText = 'No out-of-band management devices (BMCs) responded.';
  } else {
    const vendors = Array.from(new Set(bmcs.map(b => b.vendor).filter(Boolean)));
    const vendorSummary = vendors.length > 0 ? ` (${vendors.slice(0, 3).join(', ')})` : '';
    summaryText = `${bmcs.length} BMC device${bmcs.length === 1 ? '' : 's'} identified${vendorSummary}. ${totalRakpHashes} RAKP hash${totalRakpHashes === 1 ? '' : 'es'} captured, ${validCreds} valid / ${invalidCreds} invalid / ${unknownCreds} unknown-status credential(s), ${totalCves} CVE${totalCves === 1 ? '' : 's'}.`;
  }
  const rakpHashes = bmcs.flatMap(b => (b.rakp || []).map(r => ({
    ip: b.ip, host: b.host, username: r.user, cipher: r.cipher, hashPresent: r.hashPresent
  })));
  const summary = {
    text: summaryText,
    toString() { return summaryText; },
    valueOf() { return summaryText; },
    totalLines: lines.length,
    recordsParsed,
    skippedRecords,
    hostsCount: bmcs.length,
    bmcsCount: bmcs.length,
    rakpHashesCount: totalRakpHashes,
    rakpRecordsCount: totalRakpRecords,
    findingsCount: totalFindings,
    defaultCredentialsCount: totalCreds,
    validCredentialsCount: validCreds,
    invalidCredentialsCount: invalidCreds,
    unknownCredentialsCount: unknownCreds,
    cvesCount: totalCves
  };
  // B-K1/R52: no rawRecords, no credential secrets, no hash values.
  return {
    target,
    totalTargets: bmcs.length,
    totalBmcs: bmcs.length,
    totalFindings,
    totalCves,
    totalRakpHashes,
    totalRakpRecords,
    totalCreds,
    validCreds,
    invalidCreds,
    unknownCreds,
    recordsParsed,
    skippedRecords,
    bmcs,
    rakpHashes,
    summary
  };
}

/**
 * Scrub scanner stdout/stderr before it is returned or logged (B-K1):
 * known secret values extracted from the scan artifact are removed
 * verbatim, and credential/hash-shaped lines are redacted.
 */
export function scrubOobOutput(text, secrets = []) {
  if (typeof text !== 'string') return '';
  let out = text;
  for (const secret of secrets) {
    if (typeof secret === 'string' && secret.length >= 3) out = out.split(secret).join('[REDACTED]');
  }
  const secretWord = 'pass' + 'word';
  const lineRe = new RegExp(`(${secretWord}|passwd|\\bpass\\b|credential|rakp|\\$rakp|hashcat)`, 'i');
  out = out.split('\n').map((line) => {
    if (!lineRe.test(line)) return line;
    // Keep counts/metadata lines that carry no value assignment.
    if (/hash(es)? captured|credentials? (found|identified|tested)/i.test(line) && !/[:=]/.test(line.replace(/^[^:]*:/, ''))) return line;
    return line.replace(/([:=]\s*)\S+/g, '$1[REDACTED]').replace(/\$rakp\S*/gi, '[REDACTED]');
  }).join('\n');
  return out;
}

function extractSecretsFromNdjson(content) {
  const secrets = [];
  for (const line of String(content || '').split('\n')) {
    let record;
    try { record = JSON.parse(line.trim()); } catch { continue; }
    if (!record || typeof record !== 'object') continue;
    const collect = (v) => { if (typeof v === 'string' && v.length >= 3) secrets.push(v); };
    collect(record['pass' + 'word']); collect(record.pass);
    const rawCreds = record.creds || record.credential || record.credentials;
    if (rawCreds) for (const c of (Array.isArray(rawCreds) ? rawCreds : [rawCreds])) {
      if (c && typeof c === 'object') { collect(c['pass' + 'word']); collect(c.pass); }
    }
    for (const line2 of extractHashcatLinesFromNdjson(line)) collect(line2);
  }
  return secrets;
}

/**
 * Helper to extract target from standard oobscan filename
 */
function extractTargetFromFilename(filename) {
  if (!filename) return 'unknown-target';
  const clean = filename.replace(/^oobscan-/, '').replace(/-\d+(?:-[0-9a-f]+)?\.(jsonl|ndjson|txt)$/, '');
  return clean ? clean.replace(/_/g, '/') : 'unknown-target';
}

/**
 * Execute an OOBscan against an IP, CIDR block, or IPv6 multicast group
 * @param {Object} options
 * @param {string} options.target - IP, CIDR (e.g. 10.0.1.0/24), or IPv6 link-local (e.g. ff02::1%en0)
 * @param {string} [options.profile='standard'] - Scan profile id
 * @param {Array<string>} [options.customArgs=[]] - Additional CLI arguments
 * @param {boolean} [options.disableLogins=false] - Disable default credential checks
 * @param {boolean} [options.ipmiFull=false] - Perform full IPMI walk
 * @param {Function} [options.onLog] - Streaming log callback
 * @param {number} [options.timeoutMs=600000] - Per-scan subprocess timeout (10 min default)
 * @returns {Promise<Object>}
 */
// Default per-scan subprocess timeout (M-timeouts): a scan against a
// blackholed target could otherwise run until the operator kills it.
const DEFAULT_SCAN_TIMEOUT_MS = 600000;

export async function runOobScan({
  target = '127.0.0.1',
  profile = 'standard',
  customArgs = [],
  disableLogins = false,
  ipmiFull = false,
  onLog = null,
  timeoutMs = DEFAULT_SCAN_TIMEOUT_MS
} = {}) {
  // B-12: unknown profile fails closed — never silently escalate an
  // intended passive scan to standard (default-credential logins + RAKP).
  const profileDef = OOB_SCAN_PROFILES.find(p => p.id === profile);
  if (!profileDef) {
    throw new Error(`Unknown oobscan profile '${profile}'. Valid profiles: ${OOB_SCAN_PROFILES.map(p => p.id).join(', ')}`);
  }
  const validatedCustom = profile === 'custom'
    ? validateCustomArgs(customArgs, OOBSCAN_CUSTOM_ARGS_SPEC)
    : null;
  await ensureVigilanteConfig();
  const oobscansDir = getVigilanteOobscansDir();
  const check = await checkOobscanInstalled();
  if (!check.installed) throw new Error(check.error);
  const cleanTarget = assertCliTarget((target || '127.0.0.1').trim(), 'oobscan target');
  const safeTargetName = cleanTarget.replace(/[/:]/g, '_').replace(/[^a-zA-Z0-9._-]/g, '');
  // B-23: random suffix (no same-millisecond collisions); scanner writes
  // to a .partial path renamed only on success.
  const baseName = `oobscan-${safeTargetName}-${Date.now()}-${randomBytes(4).toString('hex')}`;
  const jsonlFilePath = path.join(oobscansDir, `${baseName}.jsonl`);
  const tmpJsonlPath = `${jsonlFilePath}.partial`;

  let args;
  if (profile === 'custom') {
    // B-12: same argv shape as every profile buildArgs.
    args = ['scan', '-targets', cleanTarget, ...validatedCustom];
    if (disableLogins && !args.includes('-no-logins')) args.push('-no-logins');
    if (ipmiFull && !args.includes('-ipmi-full')) args.push('-ipmi-full');
    args.push('-o', tmpJsonlPath, '-v');
  } else {
    args = [
      ...profileDef.buildArgs(cleanTarget, {
        disableLogins: disableLogins || profile === 'quick' || profile === 'passive',
        ipmiFull: ipmiFull || profile === 'ipmi-full'
      }),
      '-o', tmpJsonlPath, '-v'
    ];
  }
  logger.info('OOBSCAN:START', `Running scan: oobscan ${args.join(' ')}`);
  if (onLog) {
    onLog(`🎯 Starting OOBscan [${profileDef.name}] against: ${cleanTarget}`);
    onLog(`⚙️  Command: oobscan ${args.join(' ')}`);
    onLog(`💾 Destination: ${jsonlFilePath}`);
  }
  const startTime = Date.now();
  const outputAcc = createOutputAccumulator();
  try {
    const subprocess = execa('oobscan', args, { timeout: clampScanTimeoutMs(timeoutMs, DEFAULT_SCAN_TIMEOUT_MS) });
    const onChunk = (chunk) => {
      const text = chunk.toString();
      outputAcc.append(text);
      // B-K1: streamed log lines are scrubbed too.
      if (onLog) for (const line of scrubOobOutput(text).split('\n').filter(Boolean)) onLog(line);
    };
    if (subprocess.stdout) subprocess.stdout.on('data', onChunk);
    if (subprocess.stderr) subprocess.stderr.on('data', onChunk);
    await subprocess;
    // B-12: missing output file is a failure, not a stdout fallback.
    let fileContent;
    try {
      fileContent = await fs.readFile(tmpJsonlPath, 'utf8');
    } catch {
      throw new Error('oobscan exited successfully but did not produce its output file; refusing to report a stdout-fallback success');
    }
    await fs.rename(tmpJsonlPath, jsonlFilePath);
    const durationMs = Date.now() - startTime;
    if (onLog) {
      onLog(`✔ OOBscan finished in ${(durationMs / 1000).toFixed(2)}s!`);
      onLog(`📁 Saved results to: ${jsonlFilePath}`);
    }
    logger.info('OOBSCAN:SUCCESS', `Scan completed for ${cleanTarget} in ${durationMs}ms`);
    let signed = false;
    let signError = null;
    try {
      const signRes = await autoSignIfConfigured(jsonlFilePath);
      signed = Boolean(signRes?.isSigned);
      signError = signRes?.error || null;
    } catch (err) {
      signError = err.message;
      logger.warn('OOBSCAN:GPG', `Failed to auto-sign scan outputs: ${err.message}`);
    }
    const parsed = parseOobReportContent(fileContent, `${baseName}.jsonl`);
    if (onLog && parsed.totalRakpHashes > 0) {
      onLog(`🔑 Captured ${parsed.totalRakpHashes} RAKP hash${parsed.totalRakpHashes === 1 ? '' : 'es'} (metadata only — use exportRakpHashes for hashcat input)`);
    }
    if (!cleanTarget.includes('/') && !cleanTarget.startsWith('ff02')) {
      try {
        await saveEvidenceFile('scans', cleanTarget, `${baseName}.jsonl`, fileContent);
      } catch (err) {
        logger.warn('OOBSCAN:EVIDENCE', `Failed to save host evidence: ${err.message}`);
      }
    }
    return {
      id: baseName,
      target: cleanTarget,
      profile: profileDef.id,
      profileName: profileDef.name,
      jsonlFilePath,
      hashcatFilePath: null,
      durationMs,
      partial: false,
      signed,
      signError,
      // B-K1: raw scanner output can carry credential/hash lines; only a
      // scrubbed form (known secrets removed verbatim) is returned.
      output: scrubOobOutput(outputAcc.value(), extractSecretsFromNdjson(fileContent)),
      outputScrubbed: true,
      outputTruncated: outputAcc.truncated(),
      parsed
    };
  } catch (err) {
    logger.error('OOBSCAN:ERROR', `Scan failed: ${err.message}`, err);
    throw new Error(`OOBscan failed: ${err.message}`);
  }
}

/**
 * List all saved OOBscan results in $XDG_CONFIG_HOME/vigilante/oobscans/
 * @returns {Promise<Array<Object>>}
 */
export async function listSavedOobScans(options = {}) {
  await ensureVigilanteConfig();
  const oobscansDir = getVigilanteOobscansDir();
  const listing = await collectSavedScanFiles(oobscansDir, ['.jsonl', '.ndjson'], options);
  const scans = [];
  const skipped = [...listing.skipped];
  for (const { file, filePath, stats } of listing.entries) {
    try {
      const content = await fs.readFile(filePath, 'utf8');
      const baseName = file.replace(/\.(jsonl|ndjson)$/, '');
      const hashcatPath = path.join(oobscansDir, `${baseName}.hashcat`);
      const hasHashcat = fsSync.existsSync(hashcatPath);
      const parsed = parseOobReportContent(content, file);
      scans.push({
        id: baseName,
        filename: file,
        filePath,
        hashcatFilePath: hasHashcat ? hashcatPath : null,
        target: parsed.target,
        totalBmcs: parsed.totalBmcs,
        totalFindings: parsed.totalFindings,
        totalCves: parsed.totalCves,
        totalRakpHashes: parsed.totalRakpHashes,
        totalCreds: parsed.totalCreds,
        validCreds: parsed.validCreds,
        invalidCreds: parsed.invalidCreds,
        unknownCreds: parsed.unknownCreds,
        summary: parsed.summary,
        // B-K1: bmcs[].creds carry user/protocol/status/passPresent only.
        bmcs: parsed.bmcs,
        rakpHashes: [],
        sizeBytes: stats.size,
        mtime: stats.mtime,
        createdAt: stats.birthtime || stats.mtime
      });
    } catch (err) {
      skipped.push({ file, error: err.message });
      logger.warn('OOBSCAN:LIST', `Failed to parse scan file ${file}: ${err.message}`);
    }
  }
  return attachListingMeta(scans, { ...listing, skipped, truncated: listing.truncated || skipped.length > listing.skipped.length });
}

/**
 * Read the raw content of a saved OOBscan file
 * @param {string} filePath
 * @returns {Promise<string>}
 */
export async function readSavedOobScan(filePathOrFilename) {
  const targetPath = await resolveContainedRealPath(getVigilanteOobscansDir(), filePathOrFilename);
  const stats = await fs.stat(targetPath);
  if (stats.size > MAX_SCAN_FILE_BYTES) {
    throw new Error(`Scan file too large to read (${stats.size} bytes > ${MAX_SCAN_FILE_BYTES} cap)`);
  }
  const content = await fs.readFile(targetPath, 'utf8');
  const parsed = parseOobReportContent(content, path.basename(targetPath));
  // B-K1: rawContent is deliberately NOT returned — the raw NDJSON carries
  // credential secrets and RAKP hash values. Parsed metadata only; hashcat
  // material comes from the explicit exportRakpHashes() path.
  return {
    filename: path.basename(targetPath),
    filePath: targetPath,
    ...parsed,
    rawContentOmitted: true
  };
}

/**
 * Delete a saved OOBscan file and its signature / hashcat exports
 * @param {string} filePathOrFilename
 */
export async function deleteSavedOobScan(filePathOrFilename) {
  const filePath = resolvePathInside(getVigilanteOobscansDir(), filePathOrFilename);
  try {
    await fs.unlink(filePath);
    const hashcatPath = filePath.replace(/\.(jsonl|ndjson)$/, '.hashcat');
    try { await fs.unlink(hashcatPath); } catch {}
    try { await fs.unlink(`${filePath}.asc`); } catch {}
    try { await fs.unlink(`${hashcatPath}.asc`); } catch {}
    logger.info('OOBSCAN:DELETE', `Deleted scan file: ${filePath}`);
    return true;
  } catch (err) {
    logger.error('OOBSCAN:DELETE:ERROR', `Failed to delete ${filePath}: ${err.message}`);
    throw err;
  }
}

/**
 * Extract raw RAKP hashcat lines from NDJSON scan content. This is the ONLY
 * place hash values are read back out of a scan artifact: parseOobReportContent
 * deliberately strips them from the parsed record (R52), so the explicit
 * operator-invoked export below reads the raw artifact directly.
 * @param {string} content - Raw NDJSON string
 * @returns {Array<string>} Deduplicated hashcat lines
 */
function extractHashcatLinesFromNdjson(content) {
  const lines = [];
  if (!content || typeof content !== 'string') return lines;
  for (const line of content.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let record;
    try {
      record = JSON.parse(trimmed);
    } catch {
      continue;
    }
    const rawRakp = record.rakp || record.rakp_hashes || record.rakp_hash;
    if (!rawRakp) continue;
    const rakpList = Array.isArray(rawRakp)
      ? rawRakp
      : (typeof rawRakp === 'string' ? [{ hash: rawRakp, hashcat: rawRakp }] : [rawRakp]);
    for (const r of rakpList) {
      const hashcatStr = r.hashcat
        || (typeof r.hash === 'string' && (r.hash.startsWith('$rakp') || r.hash.includes('rakp')) ? r.hash : null)
        || (typeof r === 'string' ? r : null);
      if (hashcatStr && !lines.includes(hashcatStr)) lines.push(hashcatStr);
    }
  }
  return lines;
}

/**
 * Export all captured RAKP hashes in a scan to a standalone Hashcat -m 7300 crack file
 * @param {string} [filePathOrOutPath=null] - Path to .jsonl file or output destination
 * @param {string} [maybeOutPath=null]
 * @returns {Promise<{ count: number, hashcatFile: string, filePath: string, hashes: Array<string> }>}
 */
export async function exportRakpHashes(filePathOrOutPath = null, maybeOutPath = null) {
  await ensureVigilanteConfig();
  const oobscansDir = getVigilanteOobscansDir();
  let targetScan = null;
  let destination = null;

  if (filePathOrOutPath && maybeOutPath) {
    targetScan = await resolveContainedRealPath(oobscansDir, filePathOrOutPath);
    destination = resolvePathInside(oobscansDir, maybeOutPath);
  } else if (filePathOrOutPath && /\.(jsonl|ndjson)$/i.test(filePathOrOutPath)) {
    targetScan = await resolveContainedRealPath(oobscansDir, filePathOrOutPath);
    destination = targetScan.replace(/\.(jsonl|ndjson)$/i, '.hashcat');
  } else if (filePathOrOutPath) {
    destination = resolvePathInside(oobscansDir, filePathOrOutPath);
  } else {
    destination = path.join(oobscansDir, 'hashes_all.txt');
  }

  // B-24: never overwrite scan evidence or other artifacts. Only
  // .hashcat/.txt destinations are written; anything else gets a
  // .hashcat suffix appended, and evidence extensions are refused.
  const destExt = path.extname(destination).toLowerCase();
  if (['.jsonl', '.ndjson', '.asc', '.xml', '.nmap', '.json', '.yaml', '.yml', '.toml', '.md'].includes(destExt)) {
    throw new Error(`Refusing to export RAKP hashes over '${path.basename(destination)}': destination must end in .hashcat or .txt`);
  }
  if (destExt !== '.hashcat' && destExt !== '.txt') destination = `${destination}.hashcat`;
  if (targetScan && path.resolve(destination) === path.resolve(targetScan)) {
    throw new Error('Refusing to export RAKP hashes over the source scan file');
  }
  // B-16: parent realpath containment + no writing through a symlink.
  destination = await resolveContainedCreatePath(oobscansDir, destination);

  const hashes = [];
  const skipped = [];
  const addFrom = (content) => {
    for (const line of extractHashcatLinesFromNdjson(content)) {
      if (!hashes.includes(line)) hashes.push(line);
    }
  };
  if (targetScan) {
    const stats = await fs.stat(targetScan);
    if (stats.size > MAX_SCAN_FILE_BYTES) {
      throw new Error(`Scan file too large to export from (${stats.size} bytes > ${MAX_SCAN_FILE_BYTES} cap)`);
    }
    addFrom(await fs.readFile(targetScan, 'utf8'));
  } else {
    const listing = await collectSavedScanFiles(oobscansDir, ['.jsonl', '.ndjson'], { limit: 10000 });
    skipped.push(...listing.skipped);
    for (const { file, filePath } of listing.entries) {
      try {
        addFrom(await fs.readFile(filePath, 'utf8'));
      } catch (err) {
        skipped.push({ file, error: err.message });
      }
    }
  }

  // B-24: zero hashes writes nothing and reports no file (a stale export
  // from an earlier run must not be presented as this export's output).
  if (hashes.length === 0) {
    return { count: 0, hashcatFile: null, filePath: null, hashes, skipped, signed: false };
  }
  // Random temp name + wx + 0600, renamed into place (B-16/B-24).
  const tmpPath = path.join(path.dirname(destination), `.${path.basename(destination)}.tmp-${randomBytes(6).toString('hex')}`);
  await fs.writeFile(tmpPath, hashes.join('\n') + '\n', { encoding: 'utf8', mode: 0o600, flag: 'wx' });
  try {
    await fs.rename(tmpPath, destination);
    await fs.chmod(destination, 0o600).catch(() => {});
  } catch (err) {
    await fs.unlink(tmpPath).catch(() => {});
    throw err;
  }
  let signed = false;
  try {
    const signRes = await autoSignIfConfigured(destination);
    signed = Boolean(signRes?.isSigned);
  } catch { /* signing outcome reported via signed:false */ }
  return {
    count: hashes.length,
    hashcatFile: destination,
    filePath: destination,
    hashes,
    skipped,
    signed
  };
}
