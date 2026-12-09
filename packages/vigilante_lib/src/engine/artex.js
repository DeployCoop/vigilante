import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import { getVigilanteArtexDir, loadConfig } from './config.js';
import { logger } from '../utils/logger.js';

export const DEFAULT_ARTEX_URL = 'http://localhost:8787';
export const DEFAULT_ARTEX_PROXY_PORT = 8788;
export const DEFAULT_ARTEX_TIMEOUT_MS = 30000;
export const ARTEX_CACHE_FILE = 'artex_findings.json';

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);
const UNSAFE_TARGET_RE = /[\x00-\x1f\x7f;&|$`<>\\]/;

/**
 * Check if a hostname is a loopback address.
 */
function isLoopbackHost(hostname) {
  return LOOPBACK_HOSTS.has(String(hostname || '').toLowerCase());
}

/**
 * Validate an ARTEX API base URL. Refuses non-HTTP(S) schemes and plaintext
 * HTTP on non-loopback hosts when an auth token is attached.
 * @param {string} rawUrl
 * @param {{ hasToken?: boolean }} [options]
 * @returns {string} normalized URL without trailing slash
 */
export function validateArtexUrl(rawUrl, { hasToken = false } = {}) {
  const input = String(rawUrl || '').trim();
  if (!input) {
    throw new Error('ARTEX URL must be a non-empty http(s) URL');
  }
  let parsed;
  try {
    parsed = new URL(input);
  } catch {
    throw new Error(`Invalid ARTEX URL: ${input}`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported ARTEX URL protocol '${parsed.protocol}'; expected http: or https:`);
  }
  if (hasToken && parsed.protocol === 'http:' && !isLoopbackHost(parsed.hostname)) {
    throw new Error(
      `Refusing to send ARTEX Bearer token over plaintext http:// to non-loopback host '${parsed.hostname}'; use https://`
    );
  }
  return input.replace(/\/+$/, '');
}

/**
 * Resolve ARTEX connection settings from options -> env -> config.yaml -> default.
 * @param {Object} [options]
 */
export function resolveArtexConfig(options = {}) {
  const cfg = loadConfig();
  const rawUrl = options.url || process.env.ARTEX_URL || cfg.artex?.url || DEFAULT_ARTEX_URL;
  const token = options.token || process.env.ARTEX_TOKEN || cfg.artex?.token || null;
  const timeoutMs = Number(options.timeoutMs) > 0 ? Number(options.timeoutMs) : DEFAULT_ARTEX_TIMEOUT_MS;
  const url = validateArtexUrl(rawUrl, { hasToken: Boolean(token) });
  return { url, token, timeoutMs };
}

/**
 * Perform an HTTP request against the ARTEX REST API.
 */
export async function artexFetch(endpointPath, { method = 'GET', body = null, ...options } = {}) {
  const { url, token, timeoutMs } = resolveArtexConfig(options);
  const relPath = endpointPath.startsWith('/') ? endpointPath : `/${endpointPath}`;
  const fullUrl = `${url}${relPath}`;
  const headers = {
    Accept: 'application/json',
    ...(body !== null ? { 'Content-Type': 'application/json' } : {}),
    ...(token ? { Authorization: `Bearer ${token}` } : {})
  };

  const response = await fetch(fullUrl, {
    method,
    headers,
    ...(body !== null ? { body: JSON.stringify(body) } : {}),
    signal: AbortSignal.timeout(timeoutMs)
  });

  if (!response.ok) {
    const text = await response.text().catch(() => '');
    throw new Error(`ARTEX API ${method} ${relPath} failed (${response.status}): ${text.slice(0, 200)}`);
  }

  return response.json();
}

/**
 * Probe ARTEX server connectivity (/api/health, falling back to /api/status).
 */
export async function checkArtexConnection(options = {}) {
  const { url, token, timeoutMs } = resolveArtexConfig(options);
  for (const probePath of ['/api/health', '/api/status']) {
    try {
      const data = await artexFetch(probePath, { url, token, timeoutMs });
      return {
        connected: true,
        url,
        status: data?.status || 'ok',
        version: data?.version || null,
        proxyPort: DEFAULT_ARTEX_PROXY_PORT,
        error: null
      };
    } catch (err) {
      if (probePath === '/api/status') {
        return {
          connected: false,
          url,
          status: 'unreachable',
          version: null,
          proxyPort: DEFAULT_ARTEX_PROXY_PORT,
          error: err.message
        };
      }
    }
  }
}

/**
 * List ARTEX pentest projects.
 */
export async function listArtexProjects(options = {}) {
  const { url } = resolveArtexConfig(options);
  const data = await artexFetch('/api/projects', options);
  const projects = Array.isArray(data?.projects) ? data.projects : Array.isArray(data) ? data : [];
  return { projects, total: projects.length, url };
}

/**
 * List ARTEX pentest campaigns.
 */
export async function listArtexCampaigns(options = {}) {
  const { url } = resolveArtexConfig(options);
  const data = await artexFetch('/api/campaigns', options);
  const campaigns = Array.isArray(data?.campaigns) ? data.campaigns : Array.isArray(data) ? data : [];
  return { campaigns, total: campaigns.length, url };
}

/**
 * Validate a target/scope entry to prevent control-char or shell injection.
 */
function assertSafeTargetValue(value, label = 'target') {
  const trimmed = String(value || '').trim();
  if (!trimmed || trimmed.length > 512) {
    throw new Error(`ARTEX ${label} must be a non-empty string up to 512 characters`);
  }
  if (UNSAFE_TARGET_RE.test(trimmed)) {
    throw new Error(`ARTEX ${label} contains disallowed characters`);
  }
  return trimmed;
}

/**
 * Create and launch an autonomous pentest campaign in ARTEX.
 */
export async function createArtexCampaign(params = {}, options = {}) {
  const name = assertSafeTargetValue(params.name, 'campaign name');
  const target = assertSafeTargetValue(params.target, 'target');
  const rawScope = Array.isArray(params.scope) && params.scope.length > 0 ? params.scope : [target];
  const scope = rawScope.map((entry) => assertSafeTargetValue(entry, 'scope entry'));
  const denyRules = Array.isArray(params.denyRules)
    ? params.denyRules.map((entry) => assertSafeTargetValue(entry, 'deny rule'))
    : [];

  const parsedTurns = Number(params.maxTurns);
  const maxTurns = Number.isFinite(parsedTurns) && parsedTurns > 0
    ? Math.min(Math.max(Math.floor(parsedTurns), 1), 200)
    : 25;

  const payload = {
    name,
    target,
    scope,
    denyRules,
    approvalMode: params.approvalMode || 'human-in-the-loop',
    maxTurns,
    llmProvider: params.llmProvider || 'ollama',
    llmModel: params.llmModel || 'qwen2.5-coder'
  };

  const data = await artexFetch('/api/campaigns', {
    ...options,
    method: 'POST',
    body: payload
  });

  return data?.campaign || data;
}

/**
 * Normalize an ARTEX finding record into a consistent Vigilante structure.
 */
function normalizeArtexFinding(raw = {}) {
  return {
    id: raw.id || null,
    title: raw.title || raw.name || 'Untitled Finding',
    severity: String(raw.severity || 'info').toLowerCase(),
    target: raw.target || raw.url || null,
    cwe: raw.cwe || null,
    cvss: raw.cvss ?? null,
    evidence: raw.evidence || raw.description || null,
    httpTraffic: raw.httpTraffic || raw.http_traffic || null,
    campaignId: raw.campaignId || raw.campaign_id || null,
    discoveredAt: raw.discoveredAt || raw.discovered_at || raw.createdAt || null
  };
}

/**
 * Resolve and validate a file path inside the ARTEX config directory.
 */
function resolveSafeArtexFile(fileName) {
  const baseDir = path.resolve(getVigilanteArtexDir());
  const rawName = String(fileName || '').trim();
  if (!rawName || rawName.includes('/') || rawName.includes('\\') || rawName.includes('..') || rawName.includes('\0')) {
    throw new Error(`Invalid ARTEX artifact filename: '${fileName}'`);
  }
  const resolved = path.resolve(baseDir, rawName);
  if (!resolved.startsWith(baseDir + path.sep)) {
    throw new Error(`Path traversal rejected for ARTEX artifact: '${fileName}'`);
  }
  return { baseDir, resolved };
}

/**
 * Read the locally cached ARTEX findings file if present.
 */
export function readArtexCache() {
  try {
    const cachePath = path.join(getVigilanteArtexDir(), ARTEX_CACHE_FILE);
    if (!fsSync.existsSync(cachePath)) return null;
    const raw = fsSync.readFileSync(cachePath, 'utf8');
    return JSON.parse(raw);
  } catch (err) {
    logger.warn(`Failed to read ARTEX cache: ${err.message}`);
    return null;
  }
}

/**
 * Persist ARTEX findings cache to XDG config directory.
 */
export async function writeArtexCache(payload) {
  const { baseDir, resolved } = resolveSafeArtexFile(ARTEX_CACHE_FILE);
  await fs.mkdir(baseDir, { recursive: true });
  await fs.writeFile(resolved, JSON.stringify(payload, null, 2), 'utf8');
  return resolved;
}

/**
 * Save a JSON artifact inside the ARTEX directory with strict path containment.
 */
export async function saveArtexArtifact(artifactName, data) {
  const { baseDir, resolved } = resolveSafeArtexFile(artifactName);
  await fs.mkdir(baseDir, { recursive: true });
  await fs.writeFile(resolved, JSON.stringify(data, null, 2), 'utf8');
  return resolved;
}

/**
 * Query findings from ARTEX, optionally syncing to local cache or returning
 * an explicit synthetic/offline marker (D19) when allowSyntheticFallback=true.
 */
export async function getArtexFindings(
  { campaignId = null, severity = null, sync = false, allowSyntheticFallback = false } = {},
  options = {}
) {
  const { url } = resolveArtexConfig(options);
  const qs = new URLSearchParams();
  if (campaignId) qs.set('campaignId', String(campaignId));
  if (severity) qs.set('severity', String(severity));
  const querySuffix = qs.toString() ? `?${qs.toString()}` : '';

  try {
    const data = await artexFetch(`/api/findings${querySuffix}`, options);
    const rawList = Array.isArray(data?.findings) ? data.findings : Array.isArray(data) ? data : [];
    const findings = rawList.map(normalizeArtexFinding);
    const result = {
      findings,
      count: findings.length,
      url,
      syncedAt: new Date().toISOString(),
      synthetic: false,
      runner: 'artex'
    };
    if (sync) {
      result.cachePath = await writeArtexCache(result);
    }
    return result;
  } catch (err) {
    if (allowSyntheticFallback) {
      const fallback = {
        findings: [],
        count: 0,
        url,
        syncedAt: new Date().toISOString(),
        synthetic: true,
        runner: 'none',
        error: err.message
      };
      if (sync) {
        fallback.cachePath = await writeArtexCache(fallback);
      }
      return fallback;
    }
    throw err;
  }
}
