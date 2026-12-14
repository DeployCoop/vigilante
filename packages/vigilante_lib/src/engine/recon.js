import { execa } from 'execa';
import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import {
  getVigilanteReconDir,
  ensureVigilanteConfig,
  getHostEvidenceDir
} from './config.js';
import { autoSignIfConfigured } from './gpg.js';
import { saveEvidenceFile } from './evidence.js';
import { detectNetworkSubnets } from './nmap.js';
import { logger } from '../utils/logger.js';

// R44 (#74): pinned to the exact release tags `latest` resolved to on
// 2026-12-14 (naabu sha256:03f64a97..., httpx sha256:2dece199...).
export const NAABU_IMAGE = 'projectdiscovery/naabu:v2.8.0';
export const HTTPX_IMAGE = 'projectdiscovery/httpx:v1.13.1';

export const RECON_PROFILES = [
  {
    id: 'fast-ports',
    name: '⚡ Fast Port Discovery (Naabu)',
    description: 'High-speed asynchronous port discovery across top 100 common ports',
    tool: 'naabu',
    args: ['-top-ports', '100', '-json'],
    buildArgs: (target, opts = {}) => {
      const a = ['-host', target, '-top-ports', opts.topPorts ? String(opts.topPorts) : '100', '-json'];
      if (opts.rate) a.push('-rate', String(opts.rate));
      if (opts.timeout) a.push('-timeout', String(opts.timeout));
      return a;
    }
  },
  {
    id: 'full-ports',
    name: '🌐 Full Range Port Sweep (Naabu)',
    description: 'High-performance scan across full 1-65535 port range',
    tool: 'naabu',
    args: ['-p', '-', '-json'],
    buildArgs: (target, opts = {}) => {
      const a = ['-host', target, '-p', '-', '-json'];
      if (opts.rate) a.push('-rate', String(opts.rate));
      return a;
    }
  },
  {
    id: 'web-probe',
    name: '🌐 Web Service & Tech Stack Probe (Httpx)',
    description: 'Identify live HTTP/HTTPS services, TLS certs, status codes, and tech stacks',
    tool: 'httpx',
    args: ['-title', '-tech-detect', '-status-code', '-json'],
    buildArgs: (target, opts = {}) => {
      const a = ['-u', target, '-title', '-tech-detect', '-status-code', '-tls-grab', '-json'];
      if (opts.ports) a.push('-ports', String(opts.ports));
      if (opts.threads) a.push('-threads', String(opts.threads));
      return a;
    }
  },
  {
    id: 'deep-recon',
    name: '🔬 Combined Port Scan + Web Tech Fingerprint',
    description: 'Pipeline Naabu port discovery directly into Httpx for deep service fingerprinting',
    tool: 'combined',
    args: []
  }
];

/**
 * Check whether Naabu and Httpx binaries or containers are available
 * @returns {Promise<{ naabu: { installed: boolean, version: string, runner: string }, httpx: { installed: boolean, version: string, runner: string } }>}
 */
export async function checkReconToolsInstalled() {
  const result = {
    naabu: { installed: false, version: '', runner: 'none' },
    httpx: { installed: false, version: '', runner: 'none' }
  };

  // Check Naabu host binary
  try {
    const res = await execa('naabu', ['-version'], { timeout: 3000 });
    result.naabu = {
      installed: true,
      version: res.stdout.split('\n')[0] || 'installed',
      runner: 'host'
    };
  } catch {
    // Check container runner fallback
    try {
      await execa('docker', ['image', 'inspect', NAABU_IMAGE], { timeout: 3000 });
      result.naabu = { installed: true, version: 'docker (projectdiscovery/naabu)', runner: 'docker' };
    } catch {
      result.naabu = { installed: false, version: 'Node.js Socket Fallback', runner: 'native-fallback' };
    }
  }

  // Check Httpx host binary
  try {
    const res = await execa('httpx', ['-version'], { timeout: 3000 });
    result.httpx = {
      installed: true,
      version: res.stdout.split('\n')[0] || 'installed',
      runner: 'host'
    };
  } catch {
    try {
      await execa('docker', ['image', 'inspect', HTTPX_IMAGE], { timeout: 3000 });
      result.httpx = { installed: true, version: 'docker (projectdiscovery/httpx)', runner: 'docker' };
    } catch {
      result.httpx = { installed: false, version: 'Node.js Fetch Fallback', runner: 'native-fallback' };
    }
  }

  return result;
}

// R40: recon targets are operator-chosen but must still be a single IP,
// CIDR, or hostname — never option-shaped, never a URL, never carrying
// credentials or whitespace that could redirect a scanner.
export function validateReconTarget(target, label = 'recon target') {
  const value = assertCliTargetLike(String(target ?? ''), label);
  if (value.includes('://') || value.includes('@')) {
    throw new Error(`Invalid ${label} '${target}': must be an IP, CIDR, or hostname, not a URL`);
  }
  const [hostPart, portPart] = splitHostPort(value);
  if (portPart !== null) {
    const port = Number(portPart);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error(`Invalid ${label} '${target}': port out of range`);
    }
  }
  if (value.includes('/')) {
    const [addr, prefix] = value.split('/');
    const maxPrefix = net.isIP(addr) === 6 ? 128 : 32;
    const prefixNum = Number(prefix);
    if (net.isIP(addr) === 0 || !Number.isInteger(prefixNum) || prefixNum < 0 || prefixNum > maxPrefix) {
      throw new Error(`Invalid ${label} '${target}': must be a valid CIDR`);
    }
    return value;
  }
  if (net.isIP(hostPart) !== 0) return value;
  // A dotted-quad-shaped string must be a valid IPv4 address — all-numeric
  // labels would otherwise pass the hostname check (999.999.999.999 is not
  // a hostname, and a scanner would resolve it unpredictably).
  if (/^\d+\.\d+\.\d+\.\d+$/.test(hostPart)) {
    throw new Error(`Invalid ${label} '${target}': not a valid IPv4 address`);
  }
  if (!isValidHostname(hostPart)) {
    throw new Error(`Invalid ${label} '${target}': must be a valid IP, CIDR, or hostname`);
  }
  return value;
}

function assertCliTargetLike(value, label) {
  if (!value || value.startsWith('-') || /[\s\u0000-\u001f\u007f]/.test(value)) {
    throw new Error(`Invalid ${label} '${value}': must be non-empty, must not start with '-', and must not contain whitespace or control characters`);
  }
  return value;
}

function splitHostPort(value) {
  // IPv6 literals ([::1]:8080 or bare ::1) never carry a port here.
  if (value.startsWith('[')) {
    const close = value.indexOf(']');
    if (close === -1) return [value, null];
    const rest = value.slice(close + 1);
    return [value.slice(0, close + 1), rest.startsWith(':') ? rest.slice(1) : null];
  }
  const lastColon = value.lastIndexOf(':');
  if (lastColon === -1) return [value, null];
  // A bare IPv6 address has several colons; only host:port has exactly one.
  if (value.indexOf(':') !== lastColon) return [value, null];
  return [value.slice(0, lastColon), value.slice(lastColon + 1)];
}

function isValidHostname(host) {
  if (!host || host.length > 253) return false;
  return host.split('.').every((label) => /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(label));
}

function validateIntOpt(value, min, max, name) {
  const n = Number(value);
  if (!Number.isInteger(n) || n < min || n > max) {
    throw new Error(`Invalid recon option ${name}: must be an integer in ${min}..${max}, got '${value}'`);
  }
  return n;
}

function validateDurationOpt(value, maxSeconds, name) {
  if (typeof value === 'number' || /^\d+$/.test(String(value))) {
    return `${validateIntOpt(value, 1, maxSeconds, name)}s`;
  }
  const match = /^(\d+)([smh])$/.exec(String(value));
  if (!match) {
    throw new Error(`Invalid recon option ${name}: must be seconds or a duration like '30s'/'5m', got '${value}'`);
  }
  const seconds = Number(match[1]) * ({ s: 1, m: 60, h: 3600 })[match[2]];
  if (seconds < 1 || seconds > maxSeconds) {
    throw new Error(`Invalid recon option ${name}: must be between 1s and ${maxSeconds}s, got '${value}'`);
  }
  return `${match[1]}${match[2]}`;
}

function validatePortsOpt(value, name) {
  const parts = String(value).split(',').map((p) => p.trim()).filter(Boolean);
  if (parts.length === 0 || parts.length > 100) {
    throw new Error(`Invalid recon option ${name}: must be a comma-separated list of up to 100 ports/ranges`);
  }
  for (const part of parts) {
    if (!/^[\d-]+$/.test(part)) {
      throw new Error(`Invalid recon option ${name}: bad port spec '${part}'`);
    }
    const rangeParts = part.split('-');
    if (rangeParts.length > 2) {
      throw new Error(`Invalid recon option ${name}: invalid port range '${part}'`);
    }
    const [lo, hi] = rangeParts.map(Number);
    if (!Number.isInteger(lo) || lo < 1 || lo > 65535) {
      throw new Error(`Invalid recon option ${name}: port out of range in '${part}'`);
    }
    if (hi !== undefined && (!Number.isInteger(hi) || hi < lo || hi > 65535)) {
      throw new Error(`Invalid recon option ${name}: invalid port range '${part}'`);
    }
  }
  return parts.join(',');
}

/**
 * Validate the numeric/flag options passed to the scanner profile
 * buildArgs. Values reach scanner argv via String(), so an unvalidated
 * value could alter scanner behavior — clamp everything to ranges.
 * @param {object} [opts={}]
 * @returns {object} Sanitized copy of opts
 */
export function validateReconOpts(opts = {}) {
  const clean = { ...opts };
  if (opts.topPorts !== undefined) clean.topPorts = validateIntOpt(opts.topPorts, 1, 65535, 'topPorts');
  if (opts.rate !== undefined) clean.rate = validateIntOpt(opts.rate, 1, 100000, 'rate');
  if (opts.timeout !== undefined) clean.timeout = validateDurationOpt(opts.timeout, 3600, 'timeout');
  if (opts.ports !== undefined) clean.ports = validatePortsOpt(opts.ports, 'ports');
  if (opts.threads !== undefined) clean.threads = validateIntOpt(opts.threads, 1, 200, 'threads');
  return clean;
}

// R40: cap on a single HTTP probe body — a hostile target must not grow
// memory without limit while title/tech detection runs.
export const MAX_HTTP_PROBE_BODY_BYTES = 1024 * 1024;

// R40: cap on the retained raw scan output kept in the record.
export const MAX_RECON_OUTPUT_CHARS = 1000000;

/**
 * Native Node.js TCP port probe fallback (when external Naabu binary is missing)
 * @param {string} host
 * @param {number[]} ports
 * @param {number} [timeoutMs=800]
 * @returns {Promise<Array<{ host: string, ip: string, port: number }>>}
 */
export async function probePortsNative(host, ports = [80, 443, 22, 53, 8080, 8443, 3000], timeoutMs = 800) {
  validateReconTarget(host, 'probe host');
  if (!Array.isArray(ports) || ports.length > 1024) throw new Error('Invalid probe ports: at most 1024 ports');
  timeoutMs = Math.min(Math.max(Number(timeoutMs) || 800, 50), 10000);
  for (const port of ports) {
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error(`Invalid probe port '${port}': must be an integer in 1..65535`);
    }
  }
  const open = [];
  const promises = ports.map((port) => {
    return new Promise((resolve) => {
      const socket = new net.Socket();
      socket.setTimeout(timeoutMs);

      socket.on('connect', () => {
        open.push({ host, ip: socket.remoteAddress || host, port });
        socket.destroy();
        resolve(true);
      });

      socket.on('timeout', () => {
        socket.destroy();
        resolve(false);
      });

      socket.on('error', () => {
        socket.destroy();
        resolve(false);
      });

      socket.connect(port, host);
    });
  });

  await Promise.all(promises);
  return open.sort((a, b) => a.port - b.port);
}

/**
 * Native Node.js HTTP/HTTPS service probe fallback (when Httpx is missing)
 * @param {string} targetUrl 
 * @returns {Promise<object>}
 */
export async function probeHttpNative(targetUrl) {
  // R40: only http(s), no credentials in the URL, host must be a valid
  // IP/hostname. A bare host gets http:// prepended as before.
  targetUrl = String(targetUrl ?? '');
  let normUrl = targetUrl.startsWith('http://') || targetUrl.startsWith('https://')
    ? targetUrl
    : `http://${targetUrl}`;
  let parsedUrl;
  try {
    parsedUrl = new URL(normUrl);
  } catch {
    return { url: normUrl, host: targetUrl, status_code: 0, failed: true, error: `Invalid URL '${targetUrl}'` };
  }
  if ((parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:')
    || parsedUrl.username || parsedUrl.password) {
    return { url: normUrl, host: targetUrl, status_code: 0, failed: true, error: 'Only http(s) URLs without embedded credentials are probed' };
  }

  try {
    // Inside the try so an invalid hostname yields a failed probe result
    // (this function's contract), not a throw.
    validateReconTarget(parsedUrl.hostname, 'probe host');
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 3500);
    const res = await fetch(normUrl, {
      method: 'GET',
      // R40: do not follow redirects — a target could bounce the probe
      // to link-local/metadata or other internal services (SSRF).
      redirect: 'error',
      signal: controller.signal,
      headers: { 'User-Agent': 'Vigilante-Recon/1.0' }
    });
    // Timeout stays armed through the body read (slow-drip defence);
    // cleared in the finally-equivalent below via clearTimeout after read.

    // R40: read the body through a capped reader instead of res.text() —
    // a hostile target must not grow memory without limit.
    let bodyText = '';
    let bodyTruncated = false;
    if (res.body) {
      const reader = res.body.getReader();
      const chunks = [];
      let received = 0;
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        received += value.length;
        if (received > MAX_HTTP_PROBE_BODY_BYTES) {
          bodyTruncated = true;
          await reader.cancel().catch(() => {});
          break;
        }
        chunks.push(value);
      }
      bodyText = Buffer.concat(chunks).toString('utf8');
    }
    clearTimeout(timeout);
    const titleMatch = bodyText.match(/<title[^>]*>([^<]+)<\/title>/i);
    const title = titleMatch ? titleMatch[1].trim() : '';
    const server = res.headers.get('server') || 'unknown';

    return {
      url: normUrl,
      host: parsedUrl.hostname,
      port: Number(parsedUrl.port || (normUrl.startsWith('https') ? 443 : 80)),
      title,
      webserver: server,
      status_code: res.status,
      tech: server !== 'unknown' ? [server] : [],
      bodyTruncated,
      failed: false
    };
  } catch (err) {
    return {
      url: normUrl,
      host: targetUrl,
      status_code: 0,
      failed: true,
      error: err.message
    };
  }
}

/**
 * Parse Naabu NDJSON output stream
 * @param {string} rawOutput 
 * @returns {Array<{ host: string, ip: string, port: number }>>}
 */
export function parseNaabuOutput(rawOutput) {
  if (!rawOutput || typeof rawOutput !== 'string') return [];
  const results = [];
  const lines = rawOutput.split('\n');

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;

    // Check if JSON
    if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
      try {
        const parsed = JSON.parse(trimmed);
        results.push({
          host: parsed.host || parsed.ip,
          ip: parsed.ip || parsed.host,
          port: Number(parsed.port)
        });
        continue;
      } catch {
        // Fall back to plain text host:port
      }
    }

    // host:port format
    const match = trimmed.match(/^([^:]+):(\d+)$/);
    if (match) {
      results.push({
        host: match[1],
        ip: match[1],
        port: Number(match[2])
      });
    }
  }

  return results;
}

/**
 * Parse Httpx NDJSON output stream
 * @param {string} rawOutput 
 * @returns {Array<object>}
 */
export function parseHttpxOutput(rawOutput) {
  if (!rawOutput || typeof rawOutput !== 'string') return [];
  const results = [];
  const lines = rawOutput.split('\n');

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || !trimmed.startsWith('{')) continue;

    try {
      const parsed = JSON.parse(trimmed);
      results.push({
        url: parsed.url,
        host: parsed.input || parsed.host,
        port: parsed.port,
        title: parsed.title || '',
        webserver: parsed.webserver || '',
        status_code: parsed.status_code || 0,
        content_length: parsed.content_length,
        tech: parsed.tech || [],
        tls: parsed.tls || null,
        cname: parsed.cname || [],
        cdn: parsed.cdn || false
      });
    } catch {
      // Skip malformed lines
    }
  }

  return results;
}

/**
 * Execute a fast recon scan (Naabu, Httpx, or Native Fallback)
 * @param {string} target 
 * @param {string} profileId 
 * @param {object} [opts={}]
 * @returns {Promise<{ id: string, target: string, profile: string, timestamp: string, openPorts: Array, webServices: Array, rawOutput: string, filePath: string }>}
 */
/**
 * Run a scanner CLI the way the sibling engines (nuclei/trivy/kubeaudit)
 * do: scanners routinely exit non-zero after printing valid findings, so
 * parse whatever stdout was produced instead of aborting the whole scan.
 * Only a missing binary (ENOENT) is fatal.
 * R40: the invocation is bounded — a hung or chatty scanner cannot stall
 * the scan indefinitely or grow memory without limit.
 */
const DEFAULT_SCANNER_TIMEOUT_MS = 120000;
const SCANNER_MAX_BUFFER_BYTES = 10 * 1024 * 1024;

async function runScannerCli(bin, args, { timeoutMs = DEFAULT_SCANNER_TIMEOUT_MS } = {}) {
  try {
    const res = await execa(bin, args, { timeout: timeoutMs, maxBuffer: SCANNER_MAX_BUFFER_BYTES });
    return res.stdout;
  } catch (err) {
    if (err.code === 'ENOENT') throw err;
    return err.stdout || '';
  }
}

export async function runReconScan(target, profileId = 'fast-ports', opts = {}) {
  // R40: fail-closed validation before any scanner or network call.
  validateReconTarget(target, 'recon target');
  opts = validateReconOpts(opts);
  await ensureVigilanteConfig();
  const reconDir = getVigilanteReconDir();
  const profile = RECON_PROFILES.find((p) => p.id === profileId) || RECON_PROFILES[0];
  const tools = await checkReconToolsInstalled();

  const timestamp = new Date().toISOString();
  const scanId = `recon_${target.replace(/[^a-zA-Z0-9_.-]/g, '_')}_${Date.now()}`;
  let rawOutput = '';
  let openPorts = [];
  let webServices = [];

  if (profile.tool === 'naabu') {
    if (tools.naabu.runner === 'host') {
      const args = profile.buildArgs(target, opts);
      rawOutput = await runScannerCli('naabu', args);
      openPorts = parseNaabuOutput(rawOutput);
    } else {
      // Native socket probe fallback
      const ports = opts.topPorts ? [80, 443, 22, 21, 53, 161, 389, 8080, 8443, 9000] : [80, 443, 22, 8080];
      openPorts = await probePortsNative(target, ports);
      rawOutput = JSON.stringify(openPorts, null, 2);
    }
  } else if (profile.tool === 'httpx') {
    if (tools.httpx.runner === 'host') {
      const args = profile.buildArgs(target, opts);
      rawOutput = await runScannerCli('httpx', args);
      webServices = parseHttpxOutput(rawOutput);
    } else {
      // Native fetch fallback
      const webResult = await probeHttpNative(target);
      if (!webResult.failed) webServices.push(webResult);
      rawOutput = JSON.stringify(webServices, null, 2);
    }
  } else if (profile.tool === 'combined') {
    // Pipeline ports into web services
    const ports = [80, 443, 8080, 8443, 3000];
    openPorts = await probePortsNative(target, ports);
    for (const p of openPorts) {
      const scheme = p.port === 443 || p.port === 8443 ? 'https' : 'http';
      const webResult = await probeHttpNative(`${scheme}://${target}:${p.port}`);
      if (!webResult.failed) webServices.push(webResult);
    }
    rawOutput = JSON.stringify({ openPorts, webServices }, null, 2);
  }

  // R40: bound the retained raw output kept in the persisted record.
  let rawOutputTruncated = false;
  if (rawOutput.length > MAX_RECON_OUTPUT_CHARS) {
    rawOutput = `${rawOutput.slice(0, MAX_RECON_OUTPUT_CHARS)}\n[recon output truncated at ${MAX_RECON_OUTPUT_CHARS} characters]`;
    rawOutputTruncated = true;
  }

  const record = {
    id: scanId,
    target,
    profile: profile.id,
    timestamp,
    openPorts,
    webServices,
    rawOutput,
    rawOutputTruncated
  };

  const filePath = path.join(reconDir, `${scanId}.json`);
  await fs.writeFile(filePath, JSON.stringify(record, null, 2), 'utf8');

  // GPG sign if configured
  await autoSignIfConfigured(filePath);

  // Also save as formal evidence artifact
  // R51: saveEvidenceFile is positional (networkCidr, hostIp, fileName,
  // content) — see evidence.js.
  try {
    const cleanTarget = target.replace(/^https?:\/\//, '').split(/[:/]/)[0] || 'target';
    await saveEvidenceFile('scans', cleanTarget, `${scanId}.json`, record);
  } catch (err) {
    logger.warn('RECON', `Could not save evidence file: ${err.message}`);
  }

  return { ...record, filePath };
}

/**
 * List saved recon scans
 * @returns {Promise<Array<object>>}
 */
export async function listSavedReconScans() {
  await ensureVigilanteConfig();
  const reconDir = getVigilanteReconDir();
  try {
    const files = await fs.readdir(reconDir);
    const results = [];
    for (const f of files) {
      if (f.endsWith('.json') && !f.endsWith('.sig') && !f.endsWith('.asc')) {
        const fullPath = path.join(reconDir, f);
        try {
          const content = await fs.readFile(fullPath, 'utf8');
          const parsed = JSON.parse(content);
          results.push({
            id: parsed.id || f.replace('.json', ''),
            target: parsed.target || 'unknown',
            profile: parsed.profile || 'unknown',
            timestamp: parsed.timestamp || '',
            portsCount: (parsed.openPorts || []).length,
            webCount: (parsed.webServices || []).length,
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

/**
 * Convert recon findings to NastyMap nodes and links
 * @param {object} reconRecord 
 * @returns {{ nodes: Array, links: Array }}
 */
export function reconToTopology(reconRecord) {
  const nodes = [];
  const links = [];
  if (!reconRecord || !reconRecord.target) return { nodes, links };

  const targetNode = {
    id: reconRecord.target,
    label: reconRecord.target,
    type: 'host',
    ports: (reconRecord.openPorts || []).map((p) => p.port)
  };
  nodes.push(targetNode);

  for (const ws of reconRecord.webServices || []) {
    const serviceId = `${reconRecord.target}:${ws.port || (ws.url && ws.url.startsWith('https') ? 443 : 80)}`;
    nodes.push({
      id: serviceId,
      label: ws.title ? `${ws.title} (${ws.webserver || 'HTTP'})` : serviceId,
      type: 'service',
      statusCode: ws.status_code,
      tech: ws.tech
    });
    links.push({
      source: reconRecord.target,
      target: serviceId,
      label: `port ${ws.port}`
    });
  }

  return { nodes, links };
}
