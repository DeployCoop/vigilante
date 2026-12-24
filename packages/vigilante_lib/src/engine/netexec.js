import { execa } from 'execa';
import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import {
  getVigilanteNetexecDir,
  ensureVigilanteConfig,
  getHostEvidenceDir,
  assertCliTarget
} from './config.js';
import { autoSignIfConfigured } from './gpg.js';
import { saveEvidenceFile } from './evidence.js';
import { logger } from '../utils/logger.js';

// R44 (#74): the previous netexec/netexec ref does not exist on
// Docker Hub (404, verified 2026-12-14) so the docker path could never
// pull. The official image is ghcr.io/pennyw0rth/netexec; upstream
// publishes only the floating :latest tag (tags/list verified
// 2026-12-24: ['latest']), so pin by digest -- what :latest resolved
// to on 2026-12-24. Bump deliberately by re-resolving :latest.
export const NETEXEC_IMAGE = 'ghcr.io/pennyw0rth/netexec@sha256:9443f441202942c40b04f028c6cccb0a49036e005c01ca0fd2b0e11b8827da16';
export const NETEXEC_IMAGE_PINNED = true;

export const NETEXEC_PROFILES = [
  {
    id: 'smb-signing',
    name: '🛡️  SMB Signing & NTLM Relay Audit',
    description: 'Verify if SMB signing is required or disabled across network targets',
    protocol: 'smb',
    buildArgs: (target) => ['smb', target, '--gen-relay-list', '/dev/stdout']
  },
  {
    id: 'null-sessions',
    name: '🔓 Anonymous / Null Session Check',
    description: 'Probe for guest and anonymous RPC/SMB null session access',
    protocol: 'smb',
    buildArgs: (target) => ['smb', target, '-u', "''", '-p', "''"]
  },
  {
    id: 'pass-policy',
    name: '📋 Domain Password Policy Audit',
    description: 'Query domain password complexity and lockout threshold policies',
    protocol: 'smb',
    buildArgs: (target, opts = {}) => {
      const a = ['smb', target, '--pass-pol'];
      if (opts.user) a.push('-u', opts.user);
      if (opts.password) a.push('-p', opts.password);
      return a;
    }
  },
  {
    id: 'protocol-sweep',
    name: '🌐 Multi-Protocol Service Audit',
    description: 'Enumerate SMB, SSH, LDAP, and WinRM support and OS builds',
    protocol: 'all',
    buildArgs: (target) => ['smb', target]
  }
];

/**
 * Check whether NetExec or CrackMapExec is installed
 * @returns {Promise<{ installed: boolean, bin: string, runner: string }>}
 */
export async function checkNetexecInstalled() {
  for (const bin of ['netexec', 'nxc', 'crackmapexec']) {
    try {
      await execa(bin, ['--version'], { timeout: 3000 });
      return { installed: true, bin, runner: 'host' };
    } catch {
      // try next
    }
  }

  try {
    await execa('docker', ['image', 'inspect', NETEXEC_IMAGE], { timeout: 3000 });
    return { installed: true, bin: 'docker', runner: 'docker' };
  } catch {
    return { installed: false, bin: 'none', runner: 'native-fallback' };
  }
}

/**
 * Native SMB/LDAP/WinRM port reachability fallback
 * @param {string} target 
 * @returns {Promise<Array<{ protocol: string, port: number, open: boolean }>>}
 */
export async function probeAuthProtocolsNative(target) {
  const ports = [
    { protocol: 'SMB', port: 445 },
    { protocol: 'LDAP', port: 389 },
    { protocol: 'SSH', port: 22 },
    { protocol: 'WinRM', port: 5985 },
    { protocol: 'MSSQL', port: 1433 }
  ];

  const results = [];
  for (const p of ports) {
    const isOpen = await new Promise((resolve) => {
      const socket = new net.Socket();
      socket.setTimeout(800);
      socket.on('connect', () => {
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
      socket.connect(p.port, target);
    });

    results.push({ protocol: p.protocol, port: p.port, open: isOpen });
  }

  return results;
}

/**
 * Parse NetExec output lines
 * @param {string} rawOutput 
 * @returns {Array<object>}
 */
export function parseNetexecOutput(rawOutput) {
  if (!rawOutput || typeof rawOutput !== 'string') return [];
  const findings = [];
  const lines = rawOutput.split('\n');

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;

    // Pattern: PROTOCOL IP PORT HOSTNAME [status] message
    const match = trimmed.match(/^([A-Z0-9]+)\s+([0-9.]+)\s+(\d+)\s+([^\s]+)?\s*(.*)$/);
    if (match) {
      const protocol = match[1];
      const ip = match[2];
      const port = Number(match[3]);
      const hostname = match[4] || '';
      const detail = match[5] || '';

      const signingMatch = detail.match(/signing:(True|False|required|disabled)/i);
      const smbSigning = signingMatch ? signingMatch[1] : 'unknown';

      findings.push({
        protocol,
        ip,
        port,
        hostname,
        detail,
        smbSigning,
        isVulnerableToRelay: /signing:(False|disabled)/i.test(detail)
      });
    }
  }

  return findings;
}

// R50: a scan against a blackholed target must not run indefinitely, and
// a chatty tool must not grow the captured output without limit.
const DEFAULT_NETEXEC_TIMEOUT_MS = 120000;
const NETEXEC_MAX_BUFFER_BYTES = 10 * 1024 * 1024;

/**
 * R50: NetExec's `-p` accepts a password OR a file containing passwords,
 * so the secret never needs to appear in argv (visible via
 * /proc/<pid>/cmdline). Stage an operator password into a 0600 temp file
 * and pass the file path instead; the file is deleted after the run.
 * @param {object} opts - May carry `password` (secret) or `passwordFile`
 *   (operator-managed file path, passed through as-is).
 * @param {string} netexecDir - Directory for the temp password file
 * @returns {Promise<{ passwordArg: string|null, cleanup: () => Promise<void> }>}
 */
export async function stageNetexecPassword(opts = {}, netexecDir) {
  const noop = async () => {};
  if (opts.passwordFile) return { passwordArg: opts.passwordFile, cleanup: noop };
  if (!opts.password) return { passwordArg: null, cleanup: noop };
  const fileName = `netexec-pass-${Date.now()}-${Math.random().toString(36).slice(2, 8)}.txt`;
  const filePath = path.join(netexecDir, fileName);
  await fs.writeFile(filePath, `${opts.password}\n`, { mode: 0o600 });
  return {
    passwordArg: filePath,
    cleanup: async () => { await fs.unlink(filePath).catch(() => {}); }
  };
}

/**
 * Build fallback findings from the native port-reachability probe. An open
 * port proves only that something listens — relay exposure is UNKNOWN, not
 * false (R50: the old code claimed `isVulnerableToRelay: false` for
 * merely-open ports, a fabricated negative).
 * @param {string} target
 * @param {Array<{ protocol: string, port: number, open: boolean }>} reachable
 * @returns {Array<object>}
 */
export function nativeFallbackFindings(target, reachable) {
  return reachable.filter((r) => r.open).map((r) => ({
    protocol: r.protocol,
    ip: target,
    port: r.port,
    hostname: target,
    detail: `Native probe: ${r.protocol} listening on port ${r.port}`,
    smbSigning: 'unknown',
    isVulnerableToRelay: null
  }));
}

/**
 * Run a defensive network protocol / credential audit
 * @param {string} target
 * @param {string} [profileId='smb-signing']
 * @param {object} [opts={}] - May carry `password` (staged to a 0600 temp
 *   file, never passed on argv) or `passwordFile` (operator-managed file
 *   passed to `-p` as-is).
 * @returns {Promise<object>}
 */
export async function runNetexecAudit(target, profileId = 'smb-signing', opts = {}) {
  assertCliTarget(target, 'netexec target');
  await ensureVigilanteConfig();
  const netexecDir = getVigilanteNetexecDir();
  const profile = NETEXEC_PROFILES.find((p) => p.id === profileId) || NETEXEC_PROFILES[0];
  const tool = await checkNetexecInstalled();

  const timestamp = new Date().toISOString();
  const scanId = `netexec_${target.replace(/[^a-zA-Z0-9_.-]/g, '_')}_${Date.now()}`;
  let rawOutput = '';
  let findings = [];

  // R50: the password travels as a 0600 file path on argv, never as the
  // secret itself. buildArgs receives the staged path via scanOpts.
  const staged = await stageNetexecPassword(opts, netexecDir);
  const scanOpts = staged.passwordArg !== null ? { ...opts, password: staged.passwordArg } : opts;
  try {
    if (tool.runner === 'host') {
      try {
        const res = await execa(tool.bin, profile.buildArgs(target, scanOpts), { timeout: DEFAULT_NETEXEC_TIMEOUT_MS, maxBuffer: NETEXEC_MAX_BUFFER_BYTES });
        rawOutput = res.stdout;
        findings = parseNetexecOutput(rawOutput);
      } catch (err) {
        rawOutput = (err.stdout || '') + '\n' + (err.stderr || '');
        findings = parseNetexecOutput(rawOutput);
      }
    } else if (tool.runner === 'docker') {
      // R50 follow-up: the staged password file lives on the host, and
      // the container cannot see it — passing the host path to -p made
      // password auth fail inside the container. Bind-mount the netexec
      // dir read-only and rewrite the staged path for the container, so
      // the secret still never appears on argv. An operator-managed
      // passwordFile outside the netexec dir is staged as a 0600 copy
      // inside it first, for the same reason; a missing operator file
      // fails loudly here instead of silently running a passwordless scan.
      let dockerScanOpts = scanOpts;
      let dockerMountArgs = [];
      let dockerPasswordCleanup = async () => {};
      if (staged.passwordArg !== null) {
        const containerNetexecDir = '/vigilante-netexec';
        dockerMountArgs = ['-v', `${netexecDir}:${containerNetexecDir}:ro`];
        if (staged.passwordArg.startsWith(netexecDir + path.sep)) {
          dockerScanOpts = { ...scanOpts, password: staged.passwordArg.replace(netexecDir, containerNetexecDir) };
        } else {
          const copyName = `netexec-pass-docker-${Date.now()}-${Math.random().toString(36).slice(2, 8)}.txt`;
          const copyPath = path.join(netexecDir, copyName);
          await fs.copyFile(staged.passwordArg, copyPath);
          await fs.chmod(copyPath, 0o600);
          dockerScanOpts = { ...scanOpts, password: path.join(containerNetexecDir, copyName) };
          dockerPasswordCleanup = async () => { await fs.unlink(copyPath).catch(() => {}); };
        }
      }
      try {
        const res = await execa('docker', ['run', '--rm', ...dockerMountArgs, NETEXEC_IMAGE, ...profile.buildArgs(target, dockerScanOpts)], { timeout: DEFAULT_NETEXEC_TIMEOUT_MS, maxBuffer: NETEXEC_MAX_BUFFER_BYTES });
        rawOutput = res.stdout;
        findings = parseNetexecOutput(rawOutput);
      } catch (err) {
        rawOutput = err.stdout || '';
        findings = parseNetexecOutput(rawOutput);
      } finally {
        await dockerPasswordCleanup();
      }
    } else {
      // Native protocol reachability fallback (R50: marked synthetic below)
      const reachable = await probeAuthProtocolsNative(target);
      findings = nativeFallbackFindings(target, reachable);
      rawOutput = JSON.stringify(findings, null, 2);
    }
  } finally {
    await staged.cleanup();
  }

  // R50: only the 'host'/'docker' runners execute the tool. The native
  // fallback only proves ports are open, so the record must say so (AGENTS.md
  // Rule 4) and never fabricate a clean result.
  const ranForReal = tool.runner === 'host' || tool.runner === 'docker';
  const record = {
    id: scanId,
    target,
    profile: profile.id,
    timestamp,
    synthetic: !ranForReal,
    runner: ranForReal ? tool.runner : 'none',
    status: ranForReal ? 'COMPLETED' : 'UNKNOWN',
    findings,
    rawOutput
  };

  const filePath = path.join(netexecDir, `${scanId}.json`);
  // CDE-22: scan records are private (0600), incl. pre-existing files.
  await fs.writeFile(filePath, JSON.stringify(record, null, 2), { mode: 0o600, encoding: 'utf8' });
  await fs.chmod(filePath, 0o600).catch(() => {});

  // GPG sign if configured
  await autoSignIfConfigured(filePath);

  // Evidence file
  // R51: saveEvidenceFile is positional (networkCidr, hostIp, fileName,
  // content) — see evidence.js.
  try {
    const cleanTarget = target.replace(/^https?:\/\//, '').split(/[:/]/)[0] || 'target';
    await saveEvidenceFile('scans', cleanTarget, `${scanId}.json`, record);
  } catch (err) {
    logger.warn('NETEXEC', `Could not save evidence file: ${err.message}`);
  }

  return { ...record, filePath };
}

/**
 * List saved NetExec scans
 * @returns {Promise<Array<object>>}
 */
export async function listSavedNetexecAudits() {
  await ensureVigilanteConfig();
  const netexecDir = getVigilanteNetexecDir();
  try {
    const files = await fs.readdir(netexecDir);
    const results = [];
    for (const f of files) {
      if (f.endsWith('.json') && !f.endsWith('.sig') && !f.endsWith('.asc')) {
        const fullPath = path.join(netexecDir, f);
        try {
          const content = await fs.readFile(fullPath, 'utf8');
          const parsed = JSON.parse(content);
          results.push({
            id: parsed.id || f.replace('.json', ''),
            target: parsed.target || 'unknown',
            profile: parsed.profile || 'smb-signing',
            timestamp: parsed.timestamp || '',
            findingsCount: (parsed.findings || []).length,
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
