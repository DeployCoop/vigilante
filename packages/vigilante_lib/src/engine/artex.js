import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import dns from 'node:dns/promises';
import { getVigilanteArtexDir, loadConfig } from './config.js';
import { logger } from '../utils/logger.js';

export const DEFAULT_ARTEX_URL = 'http://localhost:8787';
export const DEFAULT_ARTEX_PROXY_PORT = 8788;
export const DEFAULT_ARTEX_TIMEOUT_MS = 30000;
export const ARTEX_CACHE_FILE = 'artex_findings.json';
export const ARTEX_MAX_SCOPE_ENTRIES = 64;
export const ARTEX_MAX_FINDINGS = 1000;
const ARTEX_MAX_RESPONSE_BYTES = 5 * 1024 * 1024;
const ARTEX_MAX_CACHE_BYTES = 10 * 1024 * 1024;
const APPROVAL_MODES = new Set(['human-in-the-loop', 'auto']);
const SEVERITIES = new Set(['critical', 'high', 'medium', 'low', 'info']);

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);
const UNSAFE_TARGET_RE = /[\x00-\x1f\x7f;&|$`<>\\]/;
// Cloud metadata / link-local destinations are never legitimate pentest scope
// from inside the SOC cluster (V01).
const BLOCKED_HOSTS = new Set([
  '169.254.169.254', '169.254.170.2', '100.100.100.200',
  'fd00:ec2::254', 'metadata.google.internal', 'metadata'
]);

function isLoopbackHost(hostname) {
  return LOOPBACK_HOSTS.has(String(hostname || '').toLowerCase());
}

/** Strip terminal control/escape sequences from upstream-supplied text (V13). */
export function sanitizeTerminalText(value, maxLength = 512) {
  return String(value ?? '')
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, '') // OSC
    .replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, '') // CSI
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '')
    .slice(0, maxLength);
}

/**
 * Validate + normalize an ARTEX API base URL (V07). Rejects userinfo, query
 * and fragment (credential-smuggling / echo surface) and returns the parsed
 * origin+path, never the raw input.
 */
export function validateArtexUrl(rawUrl, { hasToken = false } = {}) {
  const input = String(rawUrl || '').trim();
  if (!input) throw new Error('ARTEX URL must be a non-empty http(s) URL');
  let parsed;
  try {
    parsed = new URL(input);
  } catch {
    throw new Error('Invalid ARTEX URL');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported ARTEX URL protocol '${parsed.protocol}'; expected http: or https:`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('ARTEX URL must not contain embedded credentials; use ARTEX_TOKEN/config token');
  }
  if (parsed.search || parsed.hash) {
    throw new Error('ARTEX URL must not contain a query string or fragment');
  }
  if (hasToken && parsed.protocol === 'http:' && !isLoopbackHost(parsed.hostname)) {
    throw new Error(
      `Refusing to send ARTEX bearer token over plaintext http:// to non-loopback host '${parsed.hostname}'; use https://`
    );
  }
  return `${parsed.origin}${parsed.pathname.replace(/\/+$/, '')}`;
}

export function resolveArtexConfig(options = {}) {
  const cfg = loadConfig();
  const rawUrl = options.url || process.env.ARTEX_URL || cfg.artex?.url || DEFAULT_ARTEX_URL;
  const token = options.token || process.env.ARTEX_TOKEN || cfg.artex?.token || null;
  const requested = Number(options.timeoutMs);
  const timeoutMs = requested > 0 ? Math.min(requested, 120000) : DEFAULT_ARTEX_TIMEOUT_MS;
  const url = validateArtexUrl(rawUrl, { hasToken: Boolean(token) });
  return { url, token, timeoutMs };
}

/**
 * HTTP request against ARTEX (V07): redirects are errors (no bearer-token
 * redirect to another host), response size is capped, and upstream error
 * bodies are never reflected to callers.
 */
export async function artexFetch(endpointPath, { method = 'GET', body = null, ...options } = {}) {
  const { url, token, timeoutMs } = resolveArtexConfig(options);
  const relPath = endpointPath.startsWith('/') ? endpointPath : `/${endpointPath}`;
  if (relPath.startsWith('//') || /[\x00-\x1f\x7f\\]/.test(relPath)) {
    throw new Error('Invalid ARTEX endpoint path');
  }
  const headers = {
    Accept: 'application/json',
    ...(body !== null ? { 'Content-Type': 'application/json' } : {}),
    ...(token ? { Authorization: `Bearer ${token}` } : {})
  };
  const response = await fetch(`${url}${relPath}`, {
    method,
    headers,
    redirect: 'error',
    ...(body !== null ? { body: JSON.stringify(body) } : {}),
    signal: AbortSignal.timeout(timeoutMs)
  });
  const text = await response.text().catch(() => '');
  if (text.length > ARTEX_MAX_RESPONSE_BYTES) {
    throw new Error(`ARTEX API ${method} ${relPath} response exceeded ${ARTEX_MAX_RESPONSE_BYTES} bytes`);
  }
  if (!response.ok) {
    // Deliberately no upstream body: it may contain stack traces/secrets.
    throw new Error(`ARTEX API ${method} ${relPath} failed (${response.status})`);
  }
  try {
    return text ? JSON.parse(text) : null;
  } catch {
    throw new Error(`ARTEX API ${method} ${relPath} returned non-JSON response`);
  }
}

/** Probe connectivity; a bare 200 JSON blob is not proof of ARTEX (V10). */
export async function checkArtexConnection(options = {}) {
  const { url, token, timeoutMs } = resolveArtexConfig(options);
  let lastError = null;
  for (const probePath of ['/api/health', '/api/status']) {
    try {
      const data = await artexFetch(probePath, { url, token, timeoutMs });
      const looksLikeArtex = data && typeof data === 'object' &&
        (typeof data.status === 'string' || typeof data.version === 'string' ||
         data.ok === true || typeof data.health === 'string');
      if (!looksLikeArtex) throw new Error('Unexpected ARTEX health payload shape');
      const proxyPort = Number.isInteger(data.proxyPort) && data.proxyPort > 0 && data.proxyPort < 65536
        ? data.proxyPort : DEFAULT_ARTEX_PROXY_PORT;
      return {
        connected: true, url,
        status: typeof data.status === 'string' ? data.status : 'unknown',
        version: data.version || null, proxyPort, error: null
      };
    } catch (err) {
      lastError = err;
    }
  }
  return {
    connected: false, url, status: 'unreachable', version: null,
    proxyPort: DEFAULT_ARTEX_PROXY_PORT, error: lastError?.message || 'unreachable'
  };
}

export async function listArtexProjects(options = {}) {
  const { url } = resolveArtexConfig(options);
  const data = await artexFetch('/api/projects', options);
  const projects = Array.isArray(data?.projects) ? data.projects : Array.isArray(data) ? data : [];
  return { projects: projects.slice(0, ARTEX_MAX_FINDINGS), total: projects.length, url };
}

export async function listArtexCampaigns(options = {}) {
  const { url } = resolveArtexConfig(options);
  const data = await artexFetch('/api/campaigns', options);
  const campaigns = Array.isArray(data?.campaigns) ? data.campaigns : Array.isArray(data) ? data : [];
  return { campaigns: campaigns.slice(0, ARTEX_MAX_FINDINGS), total: campaigns.length, url };
}

function assertSafeTargetValue(value, label = 'target') {
  const trimmed = String(value || '').trim();
  if (!trimmed || trimmed.length > 512) {
    throw new Error(`ARTEX ${label} must be a non-empty string up to 512 characters`);
  }
  if (UNSAFE_TARGET_RE.test(trimmed) || /\s/.test(trimmed)) {
    throw new Error(`ARTEX ${label} contains disallowed characters`);
  }
  return trimmed;
}

function parseIpv4(host) {
  const parts = String(host).split('.');
  if (parts.length !== 4) return null;
  const nums = parts.map((p) => (/^\d{1,3}$/.test(p) ? Number(p) : NaN));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return nums.reduce((acc, n) => acc * 256 + n, 0);
}

/** Extract {host, path} from a target/scope entry: URL, host[:port][/path], IP, CIDR. */
function parseScopeEntry(entry) {
  let rest = entry;
  let urlPath = null;
  const scheme = rest.match(/^https?:\/\//i);
  if (scheme) {
    let parsed;
    try { parsed = new URL(rest); } catch { throw new Error(`ARTEX scope/target entry is not a valid URL: '${entry}'`); }
    if (parsed.username || parsed.password) throw new Error('ARTEX scope/target URL must not contain credentials');
    return { host: parsed.hostname.toLowerCase(), path: parsed.pathname || '/', cidr: null };
  }
  const slash = rest.indexOf('/');
  if (slash !== -1) {
    const maybeCidr = rest.slice(slash + 1);
    if (/^\d{1,2}$/.test(maybeCidr) && parseIpv4(rest.slice(0, slash)) !== null) {
      return { host: rest.slice(0, slash), path: null, cidr: Number(maybeCidr) };
    }
    urlPath = rest.slice(slash);
    rest = rest.slice(0, slash);
  }
  // host:port (not IPv6, which contains multiple colons / brackets)
  if ((rest.match(/:/g) || []).length === 1) rest = rest.split(':')[0];
  const host = rest.replace(/^\[|\]$/g, '').toLowerCase().replace(/\.$/, '');
  return { host, path: urlPath, cidr: null };
}

/** Metadata/link-local/unspecified check for a literal IP host (FG-10). */
function isBlockedIpLiteral(host) {
  const h = String(host || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (BLOCKED_HOSTS.has(h)) return true;
  const ip = parseIpv4(h);
  if (ip !== null) {
    const a = Math.floor(ip / 16777216); const b = Math.floor(ip / 65536) % 256;
    return (a === 169 && b === 254) || h === '0.0.0.0' || h === '100.100.100.200';
  }
  if (h.includes(':')) {
    if (h === '::' || /^fe[89ab]/i.test(h)) return true;
    const mapped = h.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (mapped) return isBlockedIpLiteral(mapped[1]);
  }
  return false;
}

function assertScopeEntryAllowed(entry, label, { allowWildcard = false } = {}) {
  const parsed = parseScopeEntry(entry);
  const { host, cidr } = parsed;
  // FG-10: wildcard subdomain scope is explicit opt-in only, and only
  // ever via the operator allowlist (enforced by the caller); a bare
  // '*' is never allowed.
  const isWildcard = host.startsWith('*.');
  if (!host || host === '*' || (host.includes('*') && !(allowWildcard && isWildcard
      && !host.slice(2).includes('*')))) {
    throw new Error(`ARTEX ${label} must not be a wildcard: '${entry}'`);
  }
  const bareHost = isWildcard ? host.slice(2) : host;
  // Alternate IPv4 encodings (decimal/hex/octal forms of e.g.
  // 169.254.169.254) must not slip past the literal checks.
  if (/^\d+$/.test(bareHost) || /^0x[0-9a-f]+$/i.test(bareHost)
      || bareHost.split('.').some((part) => /^0[xX]/.test(part) || /^0\d+$/.test(part))
      || bareHost.includes('%')) {
    throw new Error(`ARTEX ${label} host '${host}' uses a non-canonical address encoding`);
  }
  const ip = parseIpv4(bareHost);
  // CIDR breadth is checked before the metadata-host rejection so an
  // entry that violates both (e.g. 0.0.0.0/0) surfaces the breadth
  // error; either way the entry is rejected.
  if (ip !== null && cidr !== null) {
    if (cidr > 32) throw new Error(`ARTEX ${label} has invalid CIDR prefix /${cidr}`);
    if (cidr < 16) throw new Error(`ARTEX ${label} CIDR /${cidr} is too broad (minimum /16); enumerate narrower ranges`);
  }
  if (BLOCKED_HOSTS.has(bareHost) || isBlockedIpLiteral(bareHost)) {
    throw new Error(`ARTEX ${label} must not target cloud metadata/link-local host '${host}'`);
  }
  if (ip === null && cidr !== null) {
    throw new Error(`ARTEX ${label} CIDR entries must be IPv4`);
  }
  return parsed;
}

function targetWithinScope(target, scopeEntry) {
  const t = parseScopeEntry(target);
  const s = scopeEntry; // already parsed+validated
  const tIp = parseIpv4(t.host);
  const sIp = parseIpv4(s.host);
  if (s.cidr !== null) {
    if (tIp === null) return false;
    const mask = s.cidr === 0 ? 0 : (0xffffffff << (32 - s.cidr)) >>> 0;
    if (((tIp & mask) >>> 0) !== ((sIp & mask) >>> 0)) return false;
    if (t.cidr !== null && t.cidr < s.cidr) return false; // target range wider than scope
    return true;
  }
  if (t.cidr !== null) return false; // ranged target needs ranged scope
  // FG-10: exact-host by default. Subdomains are in scope only when the
  // scope/allowlist entry is an explicit '*.host' wildcard (apex itself
  // is not covered by its own wildcard).
  if (s.host.startsWith('*.')) {
    const suffix = s.host.slice(2);
    if (t.host === suffix || !t.host.endsWith(`.${suffix}`)) return false;
  } else if (t.host !== s.host) {
    return false;
  }
  if (s.path && s.path !== '/' && !(t.path || '/').startsWith(s.path)) return false;
  return true;
}

/**
 * Operator-configured ARTEX target allowlist (FG-10). Scope used to be
 * purely caller-declared, so any artex:run holder could declare any
 * target in scope. Now non-loopback targets/scope entries must be
 * covered by this allowlist, configured by the operator via
 * $ARTEX_ALLOWED_TARGETS (comma-separated) or `artex.allowedTargets`
 * in config.yaml (array or comma-separated). options.allowedTargets is
 * a server-side override for tests/embedding — never pass caller input.
 * Entries use scope syntax; '*.example.com' explicitly opts into
 * subdomain coverage. Loopback targets need no allowlist (local lab).
 */
export function resolveArtexAllowedTargets(options = {}) {
  let raw = options.allowedTargets;
  if (raw === undefined) {
    if (process.env.ARTEX_ALLOWED_TARGETS) {
      raw = process.env.ARTEX_ALLOWED_TARGETS.split(',');
    } else {
      const cfg = loadConfig();
      raw = cfg.artex?.allowedTargets;
      if (typeof raw === 'string') raw = raw.split(',');
    }
  }
  const entries = (Array.isArray(raw) ? raw : [])
    .map((e) => String(e || '').trim()).filter(Boolean);
  if (entries.length > ARTEX_MAX_SCOPE_ENTRIES) {
    throw new Error(`ARTEX allowedTargets is limited to ${ARTEX_MAX_SCOPE_ENTRIES} entries`);
  }
  return entries.map((entry) => ({
    entry: assertSafeTargetValue(entry, 'allowed target'),
    parsed: assertScopeEntryAllowed(entry, 'allowed target', { allowWildcard: true })
  }));
}

function isLoopbackParsed(parsed) {
  if (parsed.cidr !== null) return false;
  const host = parsed.host.replace(/^\*\./, '');
  if (host === 'localhost' || host === '::1') return true;
  const ip = parseIpv4(host);
  return ip !== null && Math.floor(ip / 16777216) === 127;
}

/** Testable exact-host/wildcard scope predicate (FG-10). */
export function isArtexTargetWithinScope(target, scopeEntry) {
  const parsed = assertScopeEntryAllowed(
    assertSafeTargetValue(scopeEntry, 'scope entry'), 'scope entry', { allowWildcard: true });
  return targetWithinScope(assertSafeTargetValue(target, 'target'), parsed);
}

/**
 * FG-10 resolve-and-check: a hostname target/scope entry must not
 * resolve to a metadata/link-local address. Resolution failure fails
 * closed (options.skipDnsResolution is a server-side escape hatch for
 * names only resolvable inside the target network; options.dnsLookup
 * is injectable for tests).
 *
 * Returns the checked address list for hostname targets, or null when
 * there is nothing to check/pin (IP literal, localhost, or skipped).
 * FG-10 TOCTOU note: ARTEX re-resolves inside its long-running pod at
 * scan time, so this check alone cannot pin the answer. The checked
 * mapping is surfaced to the caller (resolvedHosts) for operator
 * pinning via the chart's hostAliases values; the chart NetworkPolicy
 * egress exclusions are the in-cluster backstop. See
 * createArtexCampaign.
 */
async function assertHostResolvesSafely(host, options) {
  const bare = host.replace(/^\*\./, '');
  if (bare === 'localhost' || parseIpv4(bare) !== null || bare.includes(':')) return null;
  if (options.skipDnsResolution) return null;
  const lookup = options.dnsLookup || ((h) => dns.lookup(h, { all: true }));
  let addresses;
  try {
    addresses = await lookup(bare);
  } catch (err) {
    throw new Error(`ARTEX target host '${bare}' could not be resolved (${err.code || err.message}); refusing to launch`);
  }
  const list = Array.isArray(addresses) ? addresses : [addresses];
  if (list.length === 0) {
    throw new Error(`ARTEX target host '${bare}' resolved to no addresses; refusing to launch`);
  }
  const checked = [];
  for (const addr of list) {
    const ip = typeof addr === 'string' ? addr : addr?.address;
    if (ip && isBlockedIpLiteral(ip)) {
      throw new Error(`ARTEX target host '${bare}' resolves to blocked metadata/link-local address ${ip}`);
    }
    if (ip && (parseIpv4(ip) !== null || ip.includes(':')) && !checked.includes(ip)) {
      checked.push(ip);
    }
  }
  return checked;
}

/**
 * Create/launch a campaign (V01/V12). Engine-level enforcement, not just
 * web/MCP schemas: approvalMode enum, array caps, wildcard/metadata
 * rejection, and target ⊆ scope. Callers must additionally gate on the
 * dedicated `artex:run` permission (and `artex:auto` for auto mode).
 */
export async function createArtexCampaign(params = {}, options = {}) {
  const name = assertSafeTargetValue(params.name, 'campaign name');
  if (name.length > 200) throw new Error('ARTEX campaign name must be at most 200 characters');
  const target = assertSafeTargetValue(params.target, 'target');
  assertScopeEntryAllowed(target, 'target');

  const rawScope = Array.isArray(params.scope) && params.scope.length > 0 ? params.scope : [target];
  if (rawScope.length > ARTEX_MAX_SCOPE_ENTRIES) {
    throw new Error(`ARTEX scope is limited to ${ARTEX_MAX_SCOPE_ENTRIES} entries`);
  }
  const scope = rawScope.map((e) => assertSafeTargetValue(e, 'scope entry'));
  // Wildcard scope parses here but is only honoured if the operator
  // allowlist covers it (checked below, FG-10).
  const parsedScope = scope.map((e) => assertScopeEntryAllowed(e, 'scope entry', { allowWildcard: true }));
  if (!parsedScope.some((s) => targetWithinScope(target, s))) {
    throw new Error('ARTEX target is not contained within the declared scope');
  }

  const rawDeny = Array.isArray(params.denyRules) ? params.denyRules : [];
  if (rawDeny.length > ARTEX_MAX_SCOPE_ENTRIES) {
    throw new Error(`ARTEX denyRules is limited to ${ARTEX_MAX_SCOPE_ENTRIES} entries`);
  }
  // Deny rules may legitimately be broad; only shape-check them.
  const denyRules = rawDeny.map((e) => assertSafeTargetValue(e, 'deny rule'));

  const approvalMode = params.approvalMode || 'human-in-the-loop';
  if (!APPROVAL_MODES.has(approvalMode)) {
    throw new Error(`ARTEX approvalMode must be one of: ${[...APPROVAL_MODES].join(', ')}`);
  }
  const llmProvider = params.llmProvider || 'ollama';
  if (!/^[a-z0-9][a-z0-9._-]{0,63}$/.test(llmProvider)) {
    throw new Error('ARTEX llmProvider contains disallowed characters');
  }
  const llmModel = params.llmModel || 'qwen2.5-coder';
  if (!/^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/.test(llmModel)) {
    throw new Error('ARTEX llmModel contains disallowed characters');
  }
  const parsedTurns = Number(params.maxTurns);
  const maxTurns = Number.isFinite(parsedTurns) && parsedTurns > 0
    ? Math.min(Math.max(Math.floor(parsedTurns), 1), 200) : 25;

  // FG-10 operator allowlist: caller-declared scope is necessary but no
  // longer sufficient. Non-loopback target/scope entries must be
  // covered by the operator allowlist; wildcard scope likewise.
  const allowlist = resolveArtexAllowedTargets(options);
  const coveredByAllowlist = (entry) =>
    allowlist.some(({ parsed }) => targetWithinScope(entry, parsed));
  const parsedTarget = parseScopeEntry(target);
  if (!isLoopbackParsed(parsedTarget) && !coveredByAllowlist(target)) {
    throw new Error(
      'ARTEX target is not in the operator allowlist: set ARTEX_ALLOWED_TARGETS or artex.allowedTargets in config (only loopback targets run without one)');
  }
  for (let i = 0; i < scope.length; i++) {
    if (!isLoopbackParsed(parsedScope[i]) && !coveredByAllowlist(scope[i])) {
      throw new Error(
        `ARTEX scope entry '${scope[i]}' is not in the operator allowlist: set ARTEX_ALLOWED_TARGETS or artex.allowedTargets in config (wildcard scope requires an explicit operator wildcard entry)`);
    }
  }
  // FG-10 TOCTOU: the name->IP mapping is checked here, but ARTEX
  // re-resolves inside its long-running pod at scan time — there is
  // no per-campaign pod spec on this side to pin hostAliases into,
  // so a rebinding answer could differ from what was checked. What
  // bounds that window today: (1) the chart NetworkPolicy excludes
  // metadata/link-local/private/CGNAT/loopback egress from the ARTEX
  // pod, so a rebound answer cannot reach those ranges (CNI
  // enforcement permitting — verify live); (2) operators can pin
  // allowlisted names to vetted IPs via the chart's hostAliases
  // values, after which pod resolution cannot rebind those names.
  // The checked mapping is returned to the caller as resolvedHosts
  // so exactly what was vetted is visible and pinnable. It is NOT
  // sent in the campaign body: whether ARTEX honours (or tolerates)
  // such a field is unverified upstream; if upstream confirms pin
  // support, adding it to the body below is the one-line change.
  // Wildcard scope cannot be pinned (subdomains are unbounded); it
  // is recorded explicitly as unpinned — apex checked only — and
  // relies on the NetworkPolicy backstop.
  const resolvedHosts = [];
  const seenHosts = new Set();
  const checkHost = async (host) => {
    if (seenHosts.has(host)) return;
    seenHosts.add(host);
    const checked = await assertHostResolvesSafely(host, options);
    if (host.startsWith('*.')) {
      resolvedHosts.push({
        host,
        addresses: [],
        wildcard: true,
        note: options.skipDnsResolution
          ? 'wildcard scope cannot be pinned; DNS check skipped by server-side option'
          : 'wildcard scope cannot be pinned; apex checked only, NetworkPolicy egress exclusions are the backstop'
      });
    } else if (checked) {
      resolvedHosts.push({ host, addresses: checked });
    } else if (options.skipDnsResolution && host !== 'localhost'
        && parseIpv4(host) === null && !host.includes(':')) {
      resolvedHosts.push({
        host,
        addresses: [],
        skipped: true,
        note: 'DNS resolution skipped by server-side option; name unchecked and unpinned'
      });
    }
  };
  await checkHost(parsedTarget.host);
  for (const parsed of parsedScope) {
    await checkHost(parsed.host);
  }

  const data = await artexFetch('/api/campaigns', {
    ...options, method: 'POST',
    body: { name, target, scope, denyRules, approvalMode, maxTurns, llmProvider, llmModel }
  });
  const campaign = data?.campaign || data;
  if (resolvedHosts.length && campaign && typeof campaign === 'object') {
    campaign.resolvedHosts = resolvedHosts;
  }
  return campaign;
}

function normalizeArtexFinding(raw = {}) {
  const cap = (v, n) => (typeof v === 'string' ? v.slice(0, n) : v ?? null);
  return {
    id: cap(raw.id, 256),
    title: cap(raw.title || raw.name || 'Untitled Finding', 512),
    severity: SEVERITIES.has(String(raw.severity || '').toLowerCase())
      ? String(raw.severity).toLowerCase() : 'info',
    target: cap(raw.target || raw.url, 512),
    cwe: cap(raw.cwe, 64),
    cvss: typeof raw.cvss === 'number' ? raw.cvss : null,
    evidence: cap(raw.evidence || raw.description, 20000),
    httpTraffic: cap(raw.httpTraffic || raw.http_traffic, 50000),
    campaignId: cap(raw.campaignId || raw.campaign_id, 256),
    discoveredAt: cap(raw.discoveredAt || raw.discovered_at || raw.createdAt, 64)
  };
}

/** Summary-only view for MCP/status surfaces: no evidence/httpTraffic (V11). */
export function summarizeArtexFindings(result) {
  if (!result || typeof result !== 'object') return null;
  const findings = Array.isArray(result.findings) ? result.findings : [];
  const bySeverity = {};
  for (const f of findings) bySeverity[f.severity || 'info'] = (bySeverity[f.severity || 'info'] || 0) + 1;
  return {
    count: typeof result.count === 'number' ? result.count : findings.length,
    bySeverity,
    syncedAt: result.syncedAt || null,
    synthetic: Boolean(result.synthetic),
    url: result.url || null,
    findings: findings.slice(0, 100).map((f) => ({
      id: f.id ?? null, title: f.title, severity: f.severity,
      target: f.target ?? null, campaignId: f.campaignId ?? null
    }))
  };
}

const ARTIFACT_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

function resolveSafeArtexFile(fileName) {
  const baseDir = path.resolve(getVigilanteArtexDir());
  const rawName = String(fileName || '').trim();
  if (!ARTIFACT_NAME_RE.test(rawName) || rawName.includes('..')) {
    throw new Error('Invalid ARTEX artifact filename');
  }
  const resolved = path.resolve(baseDir, rawName);
  if (!resolved.startsWith(baseDir + path.sep)) {
    throw new Error('Path traversal rejected for ARTEX artifact');
  }
  return { baseDir, resolved };
}

/** Ensure dir is real (not a symlink) 0700 and target is not a symlink (V08). */
async function prepareArtexDir(baseDir, resolved) {
  await fs.mkdir(baseDir, { recursive: true, mode: 0o700 });
  const dirStat = await fs.lstat(baseDir);
  if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
    throw new Error('ARTEX directory is not a real directory; refusing to write through a symlink');
  }
  await fs.chmod(baseDir, 0o700).catch(() => {});
  const realBase = await fs.realpath(baseDir);
  const existing = await fs.lstat(resolved).catch(() => null);
  if (existing?.isSymbolicLink()) {
    throw new Error('ARTEX artifact path is a symlink; refusing to follow it');
  }
  if (!path.join(realBase, path.basename(resolved)).startsWith(realBase + path.sep)) {
    throw new Error('Path traversal rejected for ARTEX artifact');
  }
  return realBase;
}

async function writePrivateJson(baseDir, resolved, payload) {
  const realBase = await prepareArtexDir(baseDir, resolved);
  const finalPath = path.join(realBase, path.basename(resolved));
  const tmpPath = `${finalPath}.tmp-${process.pid}`;
  await fs.writeFile(tmpPath, JSON.stringify(payload, null, 2), { encoding: 'utf8', mode: 0o600, flag: 'wx' });
  await fs.rename(tmpPath, finalPath);
  await fs.chmod(finalPath, 0o600).catch(() => {});
  return finalPath;
}

export function readArtexCache() {
  try {
    const cachePath = path.join(getVigilanteArtexDir(), ARTEX_CACHE_FILE);
    const stat = fsSync.lstatSync(cachePath);
    if (stat.isSymbolicLink() || !stat.isFile() || stat.size > ARTEX_MAX_CACHE_BYTES) {
      logger.warn('ARTEX cache rejected: symlink, non-file, or oversized');
      return null;
    }
    const parsed = JSON.parse(fsSync.readFileSync(cachePath, 'utf8'));
    if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.findings)) return null;
    // Rebuild from known fields only: a poisoned cache cannot smuggle
    // success/cached or other keys into API responses (V08).
    const findings = parsed.findings.slice(0, ARTEX_MAX_FINDINGS).map(normalizeArtexFinding);
    return {
      findings,
      count: findings.length,
      url: typeof parsed.url === 'string' ? parsed.url : null,
      syncedAt: typeof parsed.syncedAt === 'string' ? parsed.syncedAt : null,
      synthetic: Boolean(parsed.synthetic),
      runner: typeof parsed.runner === 'string' ? parsed.runner : 'artex'
    };
  } catch (err) {
    if (err.code !== 'ENOENT') logger.warn(`Failed to read ARTEX cache: ${err.message}`);
    return null;
  }
}

export async function writeArtexCache(payload) {
  const { baseDir, resolved } = resolveSafeArtexFile(ARTEX_CACHE_FILE);
  return writePrivateJson(baseDir, resolved, payload);
}

export async function saveArtexArtifact(artifactName, data) {
  if (String(artifactName).trim() === ARTEX_CACHE_FILE) {
    throw new Error('ARTEX artifact must not overwrite the findings cache');
  }
  const { baseDir, resolved } = resolveSafeArtexFile(artifactName);
  return writePrivateJson(baseDir, resolved, data);
}

/**
 * Query findings (V05). Cache is written only for a successful, unfiltered,
 * non-synthetic sync — a filtered subset or offline fallback never destroys
 * the previous full cache.
 */
export async function getArtexFindings(
  { campaignId = null, severity = null, sync = false, allowSyntheticFallback = false } = {},
  options = {}
) {
  const { url } = resolveArtexConfig(options);
  if (severity && !SEVERITIES.has(String(severity).toLowerCase())) {
    throw new Error(`ARTEX severity must be one of: ${[...SEVERITIES].join(', ')}`);
  }
  const qs = new URLSearchParams();
  if (campaignId) qs.set('campaignId', String(campaignId).slice(0, 256));
  if (severity) qs.set('severity', String(severity).toLowerCase());
  const querySuffix = qs.toString() ? `?${qs.toString()}` : '';
  const filtered = Boolean(campaignId || severity);

  try {
    const data = await artexFetch(`/api/findings${querySuffix}`, options);
    const rawList = Array.isArray(data?.findings) ? data.findings : Array.isArray(data) ? data : [];
    const findings = rawList.slice(0, ARTEX_MAX_FINDINGS).map(normalizeArtexFinding);
    const result = {
      findings, count: rawList.length, url,
      syncedAt: new Date().toISOString(), synthetic: false, runner: 'artex',
      cacheWritten: false
    };
    if (sync && !filtered) {
      result.cachePath = await writeArtexCache(result);
      result.cacheWritten = true;
    } else if (sync && filtered) {
      result.cacheNote = 'Filtered findings are not written to the full findings cache';
    }
    return result;
  } catch (err) {
    if (allowSyntheticFallback) {
      // Never cached: synthetic/empty must not overwrite real findings.
      return {
        findings: [], count: 0, url, syncedAt: new Date().toISOString(),
        synthetic: true, runner: 'none', cacheWritten: false, error: err.message
      };
    }
    throw err;
  }
}
