import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import {
  getVigilanteZapDir,
  ensureVigilanteConfig,
  writePrivateFile,
  getHostEvidenceDir
} from './config.js';
import { autoSignIfConfigured } from './gpg.js';
import { saveEvidenceFile } from './evidence.js';
import { logger } from '../utils/logger.js';

// R39: the ZAP API key travels on every request, so the base URL must never
// point at an arbitrary host (SSRF). ZAP runs on loopback, inside the
// cluster (.vigilante.local), or on a private network address — anything
// else is refused fail-closed.
function isPrivateIpv4(host) {
  const parts = host.split('.').map(Number);
  if (parts.length !== 4 || parts.some(p => !Number.isInteger(p) || p < 0 || p > 255)) return false;
  const [a, b] = parts;
  // Loopback + RFC1918 only. Link-local 169.254.0.0/16 is deliberately
  // NOT allowed: the cloud metadata service lives at 169.254.169.254,
  // and an SSRF allowlist that admits link-local admits it.
  return a === 127
    || a === 10
    || (a === 172 && b >= 16 && b <= 31)
    || (a === 192 && b === 168);
}

function isPrivateIpv6(host) {
  const lower = host.toLowerCase();
  if (lower === '::1') return true;
  // Unique-local fc00::/7 only — link-local fe80::/10 is excluded for
  // the same reason as 169.254.0.0/16 above.
  return lower.startsWith('fc') || lower.startsWith('fd');
}

/**
 * Validate a ZAP base URL: http(s) only, no embedded credentials, and the
 * host must be loopback, *.vigilante.local, or a private IP. Throws on
 * anything else (fail-closed) — a disallowed URL is not "ZAP offline".
 * @param {string} rawUrl
 * @returns {string} Normalized base URL without a trailing slash
 */
export function validateZapBaseUrl(rawUrl) {
  let url;
  try {
    url = new URL(String(rawUrl));
  } catch {
    throw new Error(`Invalid ZAP base URL '${rawUrl}': must be an http(s) URL`);
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new Error(`Invalid ZAP base URL '${rawUrl}': scheme must be http or https`);
  }
  if (url.username || url.password) {
    throw new Error('Invalid ZAP base URL: credentials must not be embedded in the URL');
  }
  // URL.hostname keeps the brackets on IPv6 literals ([::1]) — strip them
  // before the IP check.
  const host = url.hostname.replace(/^\[(.*)\]$/, '$1');
  const allowed = host === 'localhost'
    || host === 'vigilante.local'
    || host.endsWith('.vigilante.local')
    || (net.isIP(host) === 4 && isPrivateIpv4(host))
    || (net.isIP(host) === 6 && isPrivateIpv6(host));
  if (!allowed) {
    throw new Error(`ZAP base URL host '${host}' is not allowed: must be loopback, *.vigilante.local, or a private IP`);
  }
  return url.toString().replace(/\/+$/, '');
}

// Default per-request timeout for ZAP API calls (R39): a hung ZAP must not
// stall the scan indefinitely. checkZapAvailable keeps its own 2s probe.
const DEFAULT_ZAP_REQUEST_TIMEOUT_MS = 10000;

async function zapFetch(url, { headers = {}, timeoutMs = DEFAULT_ZAP_REQUEST_TIMEOUT_MS } = {}) {
  const res = await fetch(url, { headers, signal: AbortSignal.timeout(timeoutMs) });
  return res;
}

export const ZAP_PROFILES = [
  {
    id: 'spider',
    name: '🕷️  Web Crawler & Attack Surface Spider',
    description: 'Map web application endpoints, URLs, forms, and parameter attack vectors',
    scanType: 'spider'
  },
  {
    id: 'active',
    name: '⚡ Active DAST Vulnerability Scan',
    description: 'Inject payloads to test for SQLi, XSS, SSRF, IDOR, and OWASP Top 10 vulnerabilities',
    scanType: 'active'
  },
  {
    id: 'quick',
    name: '⏱️  Quick Baseline DAST Audit',
    description: 'Passive spider and rapid security headers / TLS checks',
    scanType: 'passive'
  }
];

/**
 * Check whether ZAP API is reachable (in-cluster or local)
 * @param {string} [zapBaseUrl='http://zap.vigilante.local']
 * @param {string} [apiKey='']
 * @returns {Promise<{ reachable: boolean, version: string }>}
 */
export async function checkZapAvailable(zapBaseUrl = 'http://zap.vigilante.local', apiKey = '') {
  // R39: throws on a disallowed URL instead of reporting "offline".
  zapBaseUrl = validateZapBaseUrl(zapBaseUrl);
  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 2000);
    const headers = {};
    if (apiKey) headers['X-ZAP-API-Key'] = apiKey;

    const res = await fetch(`${zapBaseUrl}/JSON/core/view/version/`, {
      signal: controller.signal,
      headers
    });
    clearTimeout(timeout);

    if (res.ok) {
      const data = await res.json();
      return { reachable: true, version: data.version || 'unknown' };
    }
  } catch {
    // unreachable
  }
  return { reachable: false, version: 'offline / emulation' };
}

/**
 * Trigger or emulate a ZAP security scan
 * @param {string} targetUrl 
 * @param {string} [profileId='spider'] 
 * @param {object} [opts={}]
 * @returns {Promise<object>}
 */
export async function runZapScan(targetUrl, profileId = 'spider', opts = {}) {
  await ensureVigilanteConfig();
  const zapDir = getVigilanteZapDir();
  const profile = ZAP_PROFILES.find((p) => p.id === profileId) || ZAP_PROFILES[0];
  // R39: throws on a disallowed URL before any request (with the API key)
  // is issued.
  const zapBaseUrl = validateZapBaseUrl(opts.zapBaseUrl || 'http://zap.vigilante.local');
  const apiKey = opts.apiKey || '';

  const timestamp = new Date().toISOString();
  const scanId = `zap_${targetUrl.replace(/[^a-zA-Z0-9_.-]/g, '_')}_${Date.now()}`;
  let alerts = [];
  let urls = [];
  // CDE-4 (trivy pattern): a reachable-but-erroring ZAP, or a spider
  // that never finished, must not persist as a clean synthetic:false
  // scan. status is COMPLETED only when the spider finished and alerts
  // were fetched; ERROR on API failure; UNKNOWN when synthetic/incomplete.
  let status = 'UNKNOWN';
  let error = null;
  let spiderComplete = false;
  let spiderStatusPercent = null;

  const zapStatus = await checkZapAvailable(zapBaseUrl, apiKey);

  if (zapStatus.reachable) {
    try {
      const headers = {};
      if (apiKey) headers['X-ZAP-API-Key'] = apiKey;

      // Start spider (each ZAP call carries its own timeout — R39)
      const spiderRes = await zapFetch(`${zapBaseUrl}/JSON/spider/action/scan/?url=${encodeURIComponent(targetUrl)}`, {
        headers
      });
      if (!spiderRes.ok) throw new Error(`ZAP spider start failed (${spiderRes.status})`);
      const spiderData = await spiderRes.json();
      const scanNum = spiderData.scan;
      if (scanNum === undefined || scanNum === null) {
        throw new Error('ZAP spider start returned no scan id');
      }

      // Poll spider briefly (up to 5s); completion is surfaced on the
      // record instead of alerts being fetched regardless (CDE-4).
      for (let i = 0; i < 5; i++) {
        await new Promise((r) => setTimeout(r, 1000));
        const st = await zapFetch(`${zapBaseUrl}/JSON/spider/view/status/?scanId=${scanNum}`, { headers });
        if (!st.ok) throw new Error(`ZAP spider status failed (${st.status})`);
        const sdata = await st.json();
        spiderStatusPercent = Number.isFinite(Number(sdata.status)) ? Number(sdata.status) : null;
        if (sdata.status === '100') { spiderComplete = true; break; }
      }

      // Fetch alerts
      const alertRes = await zapFetch(`${zapBaseUrl}/JSON/core/view/alerts/?baseurl=${encodeURIComponent(targetUrl)}`, { headers });
      if (!alertRes.ok) throw new Error(`ZAP alerts fetch failed (${alertRes.status})`);
      const alertData = await alertRes.json();
      alerts = alertData.alerts || [];
      status = spiderComplete ? 'COMPLETED' : 'UNKNOWN';
      if (!spiderComplete) {
        error = `ZAP spider did not complete within the poll window (last status: ${spiderStatusPercent ?? 'unknown'}%); alerts may be incomplete`;
      }
    } catch (err) {
      status = 'ERROR';
      error = err.message;
      alerts = [];
      logger.warn('ZAP', `Error calling ZAP API: ${err.message}`);
    }
  } else {
    // Synthetic emulation fallback
    alerts = [
      {
        alert: 'Missing Anti-clickjacking Header',
        risk: 'Medium',
        confidence: 'Medium',
        url: targetUrl,
        param: 'X-Frame-Options',
        solution: 'Configure X-Frame-Options or Content-Security-Policy frame-ancestors'
      },
      {
        alert: 'Strict-Transport-Security Header Not Set',
        risk: 'Low',
        confidence: 'High',
        url: targetUrl,
        solution: 'Enable HTTP Strict Transport Security (HSTS) with max-age=31536000'
      }
    ];
    urls = [targetUrl];
  }

  // When ZAP is unreachable, the alerts above are the synthetic emulation
  // fallback, not observed findings. zapReachable already implied it, but
  // the persisted/signed record now states it explicitly like the other
  // scanner records.
  const record = {
    id: scanId,
    target: targetUrl,
    profile: profile.id,
    timestamp,
    synthetic: !zapStatus.reachable,
    runner: zapStatus.reachable ? 'api' : 'none',
    status: zapStatus.reachable ? status : 'UNKNOWN',
    error: zapStatus.reachable ? error : null,
    spiderComplete,
    spiderStatusPercent,
    // This engine only ever spiders; the 'active' profile does not start
    // an active scan, and the record must not imply it did.
    scanMode: 'spider-only',
    activeScanStarted: false,
    zapReachable: zapStatus.reachable,
    zapVersion: zapStatus.version,
    alerts,
    urls
  };

  const filePath = path.join(zapDir, `${scanId}.json`);
  // CDE-22 integrator: shared private writer (0600 + chmod tightening).
  await writePrivateFile(filePath, JSON.stringify(record, null, 2), 'utf8');

  // GPG sign if configured
  await autoSignIfConfigured(filePath);

  // Evidence file
  // R51: saveEvidenceFile is positional (networkCidr, hostIp, fileName,
  // content) — see evidence.js. The host is the URL's hostname.
  try {
    const cleanHost = targetUrl.replace(/^https?:\/\//, '').split(/[:/]/)[0] || 'target';
    await saveEvidenceFile('scans', cleanHost, `${scanId}.json`, record);
  } catch (err) {
    logger.warn('ZAP', `Could not save evidence file: ${err.message}`);
  }

  return { ...record, filePath };
}

/**
 * List saved ZAP scans
 * @returns {Promise<Array<object>>}
 */
export async function listSavedZapScans() {
  await ensureVigilanteConfig();
  const zapDir = getVigilanteZapDir();
  try {
    const files = await fs.readdir(zapDir);
    const results = [];
    for (const f of files) {
      if (f.endsWith('.json') && !f.endsWith('.sig') && !f.endsWith('.asc')) {
        const fullPath = path.join(zapDir, f);
        try {
          const content = await fs.readFile(fullPath, 'utf8');
          const parsed = JSON.parse(content);
          results.push({
            id: parsed.id || f.replace('.json', ''),
            target: parsed.target || 'unknown',
            profile: parsed.profile || 'spider',
            timestamp: parsed.timestamp || '',
            alertCount: (parsed.alerts || []).length,
            // CDE-4: provenance survives listing (trivy pattern).
            synthetic: parsed.synthetic === true,
            runner: parsed.runner || 'unknown',
            status: parsed.status || 'UNKNOWN',
            error: parsed.error || null,
            spiderComplete: parsed.spiderComplete === true,
            filePath: fullPath
          });
        } catch {
          // ignore corrupted files
        }
      }
    }
    return results.sort((a, b) => (b.timestamp || '').localeCompare(a.timestamp || ''));
  } catch {
    return [];
  }
}
