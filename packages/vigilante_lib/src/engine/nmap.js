import { execa } from 'execa';
import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { getVigilanteNmapsDir, ensureVigilanteConfig, resolvePathInside, assertCliTarget } from './config.js';
import { autoSignIfConfigured } from './gpg.js';
import { logger } from '../utils/logger.js';

export const SCAN_PROFILES = [
  {
    id: 'sweep',
    name: '🗺️  Network Ping Sweep / Host Discovery',
    description: 'Discover all live hosts and active IP addresses across a CIDR network block (-sn -T4)',
    args: ['-sn', '-T4'],
    isSubnetProfile: true
  },
  {
    id: 'net-quick',
    name: '⚡ Network Sweep & Top Ports',
    description: 'Sweep CIDR for active hosts and scan top 100 ports (-T4 -F)',
    args: ['-T4', '-F'],
    isSubnetProfile: true
  },
  {
    id: 'net-service',
    name: '🔍 Network Service & Version Mapping',
    description: 'Scan CIDR hosts for service versions on top 20 ports (-sV -T4 --top-ports 20)',
    args: ['-sV', '-T4', '--top-ports', '20'],
    isSubnetProfile: true
  },
  {
    id: 'quick',
    name: '⚡ Quick Scan (Single Host)',
    description: 'Fast scan of top 100 common ports (-T4 -F)',
    args: ['-T4', '-F']
  },
  {
    id: 'service',
    name: '🔍 Service & Version Detection',
    description: 'Probe open ports for service names and banner versions (-sV -T4)',
    args: ['-sV', '-T4']
  },
  {
    id: 'vuln',
    name: '🛡️  Vulnerability & Threat Audit',
    description: 'Run standard NSE security and CVE vulnerability scripts (-sV --script=vuln)',
    args: ['-sV', '--script=vuln']
  },
  {
    id: 'full',
    name: '🌐 Full Port Scan',
    description: 'Comprehensive scan across all 65,535 TCP ports (-p- -T4)',
    args: ['-p-', '-T4']
  },
  {
    id: 'custom',
    name: '⚙️  Custom Arguments',
    description: 'User-specified nmap flags and parameters',
    args: []
  }
];

/**
 * Check if nmap binary is installed and executable
 * @returns {Promise<{ installed: boolean, version: string, error?: string }>}
 */
export async function checkNmapInstalled() {
  try {
    const { stdout } = await execa('nmap', ['--version']);
    const match = stdout.match(/Nmap version ([^\s]+)/i);
    const version = match ? match[1] : 'installed';
    return { installed: true, version };
  } catch (err) {
    return {
      installed: false,
      version: null,
      error: `nmap not found in PATH (${err.message}). Install via 'brew install nmap' or 'sudo apt install nmap'.`
    };
  }
}

/**
 * Calculate the base network CIDR from an IPv4 address and subnet mask
 * @param {string} ip
 * @param {string} netmask
 * @returns {string|null}
 */
export function calculateSubnetCidr(ip, netmask) {
  if (!ip || !netmask) return null;
  const ipParts = ip.split('.').map(Number);
  const maskParts = netmask.split('.').map(Number);
  if (ipParts.length !== 4 || maskParts.length !== 4) return null;

  const netParts = ipParts.map((part, i) => part & maskParts[i]);
  let bits = 0;
  for (const part of maskParts) {
    bits += (part.toString(2).match(/1/g) || []).length;
  }

  return `${netParts.join('.')}/${bits}`;
}

/**
 * Auto-detect local network subnets and standard cluster CIDR ranges
 * @returns {Array<{ label: string, cidr: string, iface?: string, ip?: string }>}
 */
export function detectNetworkSubnets() {
  const subnets = [];
  try {
    const interfaces = os.networkInterfaces();
    for (const [ifaceName, addrs] of Object.entries(interfaces)) {
      if (!addrs) continue;
      for (const addr of addrs) {
        if (addr.family === 'IPv4' && !addr.internal) {
          const cidr = calculateSubnetCidr(addr.address, addr.netmask);
          if (cidr && !subnets.some(s => s.cidr === cidr)) {
            subnets.push({
              label: `Local Subnet (${ifaceName}: ${addr.address})`,
              cidr,
              iface: ifaceName,
              ip: addr.address
            });
          }
        }
      }
    }
  } catch (err) {
    logger.warn('NMAP:SUBNETS', `Failed to detect network interfaces: ${err.message}`);
  }

  // Pre-configured cluster and network subnets
  const defaults = [
    { label: 'Cluster Pod CIDR (k3s default)', cidr: '10.42.0.0/16' },
    { label: 'Cluster Service CIDR (k3s default)', cidr: '10.43.0.0/16' },
    { label: 'Docker / k3d Bridge Subnet', cidr: '172.17.0.0/16' },
    { label: 'Private Subnet (Example)', cidr: '10.0.1.0/24' }
  ];

  for (const item of defaults) {
    if (!subnets.some(s => s.cidr === item.cidr)) {
      subnets.push(item);
    }
  }

  return subnets;
}

/**
 * Get the XDG directory where nmap scans are stored
 * @returns {string}
 */
export function getNmapsDir() {
  return getVigilanteNmapsDir();
}

/**
 * Parse an Nmap report text into structured host and port metadata
 * @param {string} content
 * @param {string} filename
 * @returns {Object}
 */
export function parseNmapReportContent(content, filename = '') {
  const isCidr = content.includes('IP addresses') || filename.includes('_') || filename.includes('%2F');
  
  // Parse overall summary line: Nmap done: 256 IP addresses (4 hosts up) scanned in 2.15 seconds
  const doneMatch = content.match(/Nmap done:\s+(\d+)\s+IP addresses?\s+\((\d+)\s+hosts?\s+up\)\s+scanned in\s+([\d.]+)\s+seconds/i);
  const totalScanned = doneMatch ? parseInt(doneMatch[1], 10) : 1;
  const hostsUp = doneMatch ? parseInt(doneMatch[2], 10) : 0;
  const durationSec = doneMatch ? parseFloat(doneMatch[3]) : 0;

  // Split report into host sections
  const hostSections = content.split(/Nmap scan report for /g).filter(Boolean);
  const discoveredHosts = [];
  let totalOpenPorts = 0;

  for (const section of hostSections) {
    if (!section.trim() || section.startsWith('Starting Nmap')) continue;

    const lines = section.split('\n');
    const headerLine = lines[0].trim();
    
    // Parse host and IP: e.g. "localhost (127.0.0.1)" or "10.0.1.5"
    let hostName = headerLine;
    let ipAddress = headerLine;
    const ipMatch = headerLine.match(/^([^\s]+)\s+\(([\d.]+)\)/);
    if (ipMatch) {
      hostName = ipMatch[1];
      ipAddress = ipMatch[2];
    } else {
      const bareIpMatch = headerLine.match(/^([\d.]+)/);
      if (bareIpMatch) {
        ipAddress = bareIpMatch[1];
      }
    }

    // Check if host is up
    const isUp = section.includes('Host is up');
    const latencyMatch = section.match(/Host is up \(([\d.]+s) latency\)/);
    const latency = latencyMatch ? latencyMatch[1] : null;

    // Parse open ports in this section
    const openPorts = [];
    for (const line of lines) {
      const portMatch = line.match(/^(\d+\/\w+)\s+(open)\s+([^\s]+)(?:\s+(.*))?/);
      if (portMatch) {
        openPorts.push({
          port: portMatch[1],
          state: portMatch[2],
          service: portMatch[3],
          version: (portMatch[4] || '').trim()
        });
        totalOpenPorts++;
      }
    }

    if (isUp || openPorts.length > 0) {
      discoveredHosts.push({
        host: hostName,
        ip: ipAddress,
        isUp,
        latency,
        openPortsCount: openPorts.length,
        openPorts
      });
    }
  }

  // Extract target from filename or first host
  const targetMatch = content.match(/Nmap scan report for ([^\n\r]+)/i);
  const target = targetMatch ? targetMatch[1].trim() : extractTargetFromFilename(filename);

  // Formulate human summary
  let summary = '';
  if (totalScanned > 1 || isCidr || discoveredHosts.length > 1) {
    summary = `${discoveredHosts.length || hostsUp} live hosts found across network (${totalOpenPorts} open ports total)`;
  } else if (discoveredHosts.length === 1 && discoveredHosts[0].openPortsCount > 0) {
    const ports = discoveredHosts[0].openPorts.map(p => `${p.port} (${p.service})`);
    summary = `${ports.length} open ports: ${ports.slice(0, 4).join(', ')}${ports.length > 4 ? '...' : ''}`;
  } else if (content.includes('0 hosts up')) {
    summary = 'Network / Host down (0 hosts up)';
  } else {
    summary = 'Scan completed (no open ports detected)';
  }

  return {
    target,
    isCidr: totalScanned > 1 || isCidr,
    totalScanned,
    hostsUp: discoveredHosts.length || hostsUp,
    durationSec,
    totalOpenPorts,
    discoveredHosts,
    summary
  };
}

/**
 * List all historical saved nmap scan files in $XDG_CONFIG_HOME/vigilante/nmaps/
 * @returns {Promise<Array<Object>>}
 */
export async function listSavedNmapScans() {
  await ensureVigilanteConfig();
  const nmapsDir = getVigilanteNmapsDir();
  const scans = [];

  try {
    const files = await fs.readdir(nmapsDir);
    const nmapFiles = files.filter(f => f.endsWith('.nmap') || f.endsWith('.txt'));

    for (const file of nmapFiles) {
      const filePath = path.join(nmapsDir, file);
      try {
        const stats = await fs.stat(filePath);
        const content = await fs.readFile(filePath, 'utf8');

        const baseName = file.replace(/\.(nmap|txt)$/, '');
        const xmlPath = path.join(nmapsDir, `${baseName}.xml`);
        const hasXml = fsSync.existsSync(xmlPath);

        const parsed = parseNmapReportContent(content, file);

        scans.push({
          id: baseName,
          filename: file,
          filePath,
          xmlPath: hasXml ? xmlPath : null,
          target: parsed.target,
          isCidr: parsed.isCidr,
          summary: parsed.summary,
          hostsUp: parsed.hostsUp,
          totalScanned: parsed.totalScanned,
          totalOpenPorts: parsed.totalOpenPorts,
          discoveredHosts: parsed.discoveredHosts,
          openPortsCount: parsed.totalOpenPorts,
          sizeBytes: stats.size,
          mtime: stats.mtime,
          createdAt: stats.birthtime || stats.mtime
        });
      } catch (err) {
        logger.warn('NMAP:LIST', `Failed to parse scan file ${file}: ${err.message}`);
      }
    }
  } catch (err) {
    logger.warn('NMAP:LIST', `Failed to read nmaps directory: ${err.message}`);
  }

  // Sort newest first
  return scans.sort((a, b) => b.mtime - a.mtime);
}

/**
 * Helper to extract target from standard filename
 */
function extractTargetFromFilename(filename) {
  const clean = filename.replace(/^nmap-/, '').replace(/-\d+\.(nmap|txt)$/, '');
  return clean ? clean.replace(/_/g, '/') : 'unknown-target';
}

/**
 * Execute an nmap scan against a single IP, hostname, or CIDR network block
 * @param {Object} options
 * @param {string} options.target - IP, CIDR (e.g. 10.0.1.0/24), hostname, or domain to scan
 * @param {string} [options.profile='quick'] - Scan profile id
 * @param {Array<string>} [options.customArgs=[]] - Additional nmap arguments
 * @param {Function} [options.onLog] - Streaming log callback
 * @param {number} [options.timeoutMs=600000] - Per-scan subprocess timeout (10 min default)
 * @returns {Promise<Object>}
 */
// Default per-scan subprocess timeout (M-timeouts): a scan against a
// blackholed target could otherwise run until the operator kills it.
const DEFAULT_SCAN_TIMEOUT_MS = 600000;

// R52: cap accumulated subprocess output so a chatty scanner cannot grow
// memory without limit. The runner keeps the first MAX_SCAN_OUTPUT_CHARS
// bytes and notes the truncation in the returned record.
export const MAX_SCAN_OUTPUT_CHARS = 1000000;

/**
 * Streaming accumulator that caps retained output at maxChars.
 * @param {number} [maxChars=MAX_SCAN_OUTPUT_CHARS]
 * @returns {{ append: (chunk: string) => void, value: () => string, truncated: () => boolean }}
 */
export function createOutputAccumulator(maxChars = MAX_SCAN_OUTPUT_CHARS) {
  let text = '';
  let wasTruncated = false;
  return {
    append(chunk) {
      if (wasTruncated) return;
      const s = String(chunk ?? '');
      if (text.length + s.length > maxChars) {
        text += s.slice(0, Math.max(0, maxChars - text.length));
        text += `\n[scan output truncated at ${maxChars} characters]`;
        wasTruncated = true;
      } else {
        text += s;
      }
    },
    value() { return text; },
    truncated() { return wasTruncated; }
  };
}

// R17: `customArgs` arrives from MCP/CLI callers as a string or an array
// and used to be spread verbatim into scanner argv (arbitrary flags:
// --script, -o, -iL, extra targets). The engine validates it itself —
// defense in depth alongside the MCP dispatcher's normalization — so a
// caller that reaches the engine directly gets the same fail-closed gate.
/**
 * Normalize caller-supplied custom args to an array of strings.
 * @param {string|Array<string>|null|undefined} input
 * @returns {Array<string>}
 */
export function normalizeCustomArgs(input) {
  if (input === undefined || input === null) return [];
  if (typeof input === 'string') return input.split(/\s+/).filter(Boolean);
  if (Array.isArray(input)) {
    for (const token of input) {
      if (typeof token !== 'string') {
        throw new Error('customArgs entries must be strings');
      }
    }
    return [...input];
  }
  throw new Error('customArgs must be a string or an array of strings');
}

const isIntInRange = (value, min, max, flag) => {
  const n = Number(value);
  if (!Number.isInteger(n) || n < min || n > max) {
    throw new Error(`customArgs: ${flag} must be an integer in ${min}..${max}, got '${value}'`);
  }
  return String(n);
};

const isDurationInRange = (value, maxSeconds, flag) => {
  const match = /^(\d+)([smh])$/.exec(String(value));
  if (!match) {
    throw new Error(`customArgs: ${flag} must be a duration like '30s', '5m' or '1h', got '${value}'`);
  }
  const seconds = Number(match[1]) * ({ s: 1, m: 60, h: 3600 })[match[2]];
  if (seconds < 1 || seconds > maxSeconds) {
    throw new Error(`customArgs: ${flag} must be between 1s and ${maxSeconds}s, got '${value}'`);
  }
  return `${match[1]}${match[2]}`;
};

const isPortSpec = (value, flag) => {
  if (!/^[\d,\-]+$/.test(String(value))) {
    throw new Error(`customArgs: ${flag} must be a comma-separated list of ports/ranges, got '${value}'`);
  }
  for (const part of String(value).split(',')) {
    if (!part) throw new Error(`customArgs: ${flag} contains an empty port spec`);
    const rangeParts = part.split('-');
    if (rangeParts.length > 2) throw new Error(`customArgs: ${flag} invalid port range '${part}'`);
    const [lo, hi] = rangeParts.map(Number);
    if (!Number.isInteger(lo) || lo < 1 || lo > 65535) {
      throw new Error(`customArgs: ${flag} port out of range in '${part}'`);
    }
    if (hi !== undefined && (!Number.isInteger(hi) || hi < lo || hi > 65535)) {
      throw new Error(`customArgs: ${flag} invalid port range '${part}'`);
    }
  }
  return String(value);
};

// Allowlist for nmap `custom` profiles: timing/service flags that cannot
// execute scripts, write files, or add targets. Everything else —
// --script, -oN/-oX/-oG/-oA, -iL, --script-args, -iR, positional targets —
// is rejected. Targets are always appended by the runner itself.
export const NMAP_CUSTOM_ARGS_SPEC = {
  flags: new Set([
    '-F', '-sV', '-sS', '-sT', '-sU', '-sn', '-Pn', '-n', '-v', '-vv',
    '--open', '-O', '--reason', '-sP'
  ]),
  timing: /^-T[0-5]$/,
  valued: {
    '--top-ports': (v) => isIntInRange(v, 1, 65535, '--top-ports'),
    '-p': (v) => isPortSpec(v, '-p'),
    '--max-retries': (v) => isIntInRange(v, 0, 100, '--max-retries'),
    '--host-timeout': (v) => isDurationInRange(v, 3600, '--host-timeout')
  }
};

// Allowlist for oobscan `custom` profiles. The runner already appends -o
// and -v itself, so custom args are limited to the login/IPMI switches.
export const OOBSCAN_CUSTOM_ARGS_SPEC = {
  flags: new Set(['-no-logins', '-ipmi-full', '-v', '-vv']),
  timing: null,
  valued: {}
};

/**
 * Normalize and validate caller-supplied custom scanner args against an
 * allowlist spec. Throws on the first disallowed token (fail-closed).
 * @param {string|Array<string>|null|undefined} input
 * @param {{ flags: Set<string>, timing: RegExp|null, valued: Record<string, (v: string) => string> }} spec
 * @returns {Array<string>} Validated argv tokens
 */
export function validateCustomArgs(input, spec) {
  const args = normalizeCustomArgs(input);
  const out = [];
  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (!token.startsWith('-')) {
      throw new Error(`customArgs: unexpected positional argument '${token}' (targets are added by the runner)`);
    }
    if (spec.flags.has(token)) {
      out.push(token);
      continue;
    }
    if (spec.timing && spec.timing.test(token)) {
      out.push(token);
      continue;
    }
    if (Object.hasOwn(spec.valued, token)) {
      const value = args[++i];
      if (value === undefined || value.startsWith('-')) {
        throw new Error(`customArgs: flag '${token}' requires a value`);
      }
      out.push(token, spec.valued[token](value));
      continue;
    }
    throw new Error(`customArgs: flag '${token}' is not allowed`);
  }
  return out;
}

export async function runNmapScan({
  target = '127.0.0.1',
  profile = 'quick',
  customArgs = [],
  onLog = null,
  timeoutMs = DEFAULT_SCAN_TIMEOUT_MS
} = {}) {
  await ensureVigilanteConfig();
  const nmapsDir = getVigilanteNmapsDir();
  const check = await checkNmapInstalled();
  if (!check.installed) {
    throw new Error(check.error);
  }

  // The target is the final positional argument: a leading-dash value
  // would be parsed as nmap options (e.g. -iL file reads, -oN overwrite).
  const cleanTarget = assertCliTarget((target || '127.0.0.1').trim(), 'nmap target');
  // Safe filename replacing / and : with _
  const safeTargetName = cleanTarget.replace(/[/:]/g, '_').replace(/[^a-zA-Z0-9._-]/g, '');
  const timestamp = Date.now();
  const baseName = `nmap-${safeTargetName}-${timestamp}`;
  const nmapFilePath = path.join(nmapsDir, `${baseName}.nmap`);
  const xmlFilePath = path.join(nmapsDir, `${baseName}.xml`);

  const profileDef = SCAN_PROFILES.find(p => p.id === profile) || SCAN_PROFILES[0];
  // R17: custom args are normalized + allowlisted here, not spread verbatim
  // into argv. Throws before any subprocess is spawned.
  const profileArgs = profile === 'custom'
    ? validateCustomArgs(customArgs, NMAP_CUSTOM_ARGS_SPEC)
    : profileDef.args;

  const nmapArgs = [
    ...profileArgs,
    '-oN',
    nmapFilePath,
    '-oX',
    xmlFilePath,
    cleanTarget
  ];

  logger.info('NMAP:START', `Running scan: nmap ${nmapArgs.join(' ')}`);
  if (onLog) {
    onLog(`🎯 Starting Nmap [${profileDef.name}] against: ${cleanTarget}`);
    onLog(`⚙️  Command: nmap ${nmapArgs.join(' ')}`);
    onLog(`💾 Destination: ${nmapFilePath}`);
  }

  const startTime = Date.now();
  // R52: retained output is capped (see MAX_SCAN_OUTPUT_CHARS); live
  // onLog streaming is unaffected, only the accumulated record is bounded.
  const outputAcc = createOutputAccumulator();
  let fullOutput = '';

  try {
    const subprocess = execa('nmap', nmapArgs, { timeout: timeoutMs });

    if (subprocess.stdout) {
      subprocess.stdout.on('data', (chunk) => {
        const text = chunk.toString();
        outputAcc.append(text);
        if (onLog) {
          const lines = text.split('\n').filter(Boolean);
          for (const line of lines) {
            onLog(line);
          }
        }
      });
    }

    if (subprocess.stderr) {
      subprocess.stderr.on('data', (chunk) => {
        const text = chunk.toString();
        logger.warn('NMAP:STDERR', text);
      });
    }

    await subprocess;
    const durationMs = Date.now() - startTime;

    if (onLog) {
      onLog(`✔ Nmap scan finished in ${(durationMs / 1000).toFixed(2)}s!`);
      onLog(`📁 Saved results to: ${nmapFilePath}`);
    }

    logger.info('NMAP:SUCCESS', `Scan completed for ${cleanTarget} in ${durationMs}ms`);

    // Auto-sign scan reports if GPG is configured
    try {
      await autoSignIfConfigured(nmapFilePath);
      await autoSignIfConfigured(xmlFilePath);
    } catch (err) {
      logger.warn('NMAP:GPG', `Failed to auto-sign scan outputs: ${err.message}`);
    }

    fullOutput = outputAcc.value();
    const parsed = parseNmapReportContent(fullOutput, `${baseName}.nmap`);

    return {
      id: baseName,
      target: cleanTarget,
      isCidr: parsed.isCidr,
      profile: profileDef.id,
      profileName: profileDef.name,
      nmapFilePath,
      xmlFilePath,
      durationMs,
      output: fullOutput,
      outputTruncated: outputAcc.truncated(),
      parsed
    };
  } catch (err) {
    logger.error('NMAP:ERROR', `Scan failed: ${err.message}`, err);
    throw new Error(`Nmap scan failed: ${err.message}`);
  }
}

/**
 * Delete a saved scan and its accompanying XML file
 * @param {string} filePath - Path to .nmap file
 */
export async function deleteSavedScan(filePath) {
  // Saved scans live in the XDG nmaps directory; in-repo callers pass
  // listing paths from there. Refuse anything outside it.
  filePath = resolvePathInside(getVigilanteNmapsDir(), filePath);
  try {
    await fs.unlink(filePath);
    const xmlPath = filePath.replace(/\.(nmap|txt)$/, '.xml');
    try {
      await fs.unlink(xmlPath);
    } catch {
      // Ignore
    }
    try {
      await fs.unlink(`${filePath}.asc`);
      await fs.unlink(`${xmlPath}.asc`);
    } catch {
      // Ignore
    }
    logger.info('NMAP:DELETE', `Deleted scan file: ${filePath}`);
    return true;
  } catch (err) {
    logger.error('NMAP:DELETE:ERROR', `Failed to delete ${filePath}: ${err.message}`);
    throw err;
  }
}

/**
 * Read the contents of a saved scan
 * @param {string} filePath
 * @returns {Promise<string>}
 */
export async function readSavedScan(filePath) {
  const targetPath = resolvePathInside(getVigilanteNmapsDir(), filePath);
  return await fs.readFile(targetPath, 'utf8');
}
