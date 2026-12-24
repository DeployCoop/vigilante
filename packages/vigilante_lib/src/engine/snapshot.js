/**
 * VIGILANTE Live Container Memory & Ephemeral Disk Snapshot Engine
 * Captures container volatile state (/proc/$PID), overlayfs upper-layer disk diffs,
 * hashes modified/added binaries, and produces cryptographically sealed forensic snapshot archives.
 *
 * Honesty rules: a nonexistent pid fails closed (mock volatiles only on
 * explicit allowSynthetic, marked synthetic:true/runner:'none' end to
 * end); a missing/unreadable rootfs yields an incomplete diff, never a
 * sealed "clean" one; traversal is capped and stream-hashed.
 */

import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { getVigilanteEvidenceDir, requireSnapshotSealingKey, resolveSnapshotSealingKey, sanitizePathComponent, resolvePathInside } from './config.js';
import { logger } from '../utils/logger.js';

export const SNAPSHOT_DIFF_CAPS = {
  maxFiles: 10000,
  maxDepth: 32,
  maxHashBytesPerFile: 256 * 1024 * 1024,
  maxTotalHashBytes: 2 * 1024 * 1024 * 1024,
  maxErrors: 100
};

function redactCmdline(cmdline) {
  if (!cmdline) return cmdline;
  return cmdline
    .replace(/((?:password|passwd|pwd|token|secret|api[-_]?key|credential|auth)[\w-]*\s*[=:]\s*)\S+/gi, '$1[REDACTED]')
    .replace(/(Bearer\s+)\S+/gi, '$1[REDACTED]');
}

/**
 * Capture volatile runtime state of a containerized process.
 * Fails closed when the pid does not exist; synthetic mock data only
 * when options.allowSynthetic === true, and then marked as such.
 */
export async function captureContainerVolatiles(pid, options = {}) {
  const p = Number(pid);
  if (!Number.isInteger(p) || p <= 0) {
    throw new Error(`Invalid pid '${pid}': expected a positive integer`);
  }
  const volatiles = {
    pid: p,
    timestamp: new Date().toISOString(),
    cmdline: null,
    status: {},
    openFds: [],
    openFdsTruncated: false,
    networkSockets: [],
    environment: {},
    coverage: { cmdline: 'not-captured', status: 'not-captured', openFds: 'not-captured', environment: 'not-captured', networkSockets: 'not-captured' },
    isMock: false,
    synthetic: false
  };

  const procPath = `/proc/${p}`;
  if (!fsSync.existsSync(procPath)) {
    if (options.allowSynthetic !== true) {
      throw new Error(`Cannot capture volatiles: /proc/${p} does not exist (refusing to fabricate process state)`);
    }
    volatiles.isMock = true;
    volatiles.synthetic = true;
    volatiles.runner = 'none';
    volatiles.cmdline = options.mockCmdline || '/usr/local/bin/worker --config=/etc/prod.yaml';
    volatiles.status = { Name: 'worker', State: 'R (running)', PPid: '1', Threads: '4' };
    volatiles.openFds = [
      { fd: 0, target: '/dev/null' },
      { fd: 1, target: '/var/log/worker.log' },
      { fd: 3, target: 'socket:[44192]' }
    ];
    volatiles.coverage = { cmdline: 'synthetic', status: 'synthetic', openFds: 'synthetic', environment: 'not-captured', networkSockets: 'not-captured' };
    return volatiles;
  }

  try {
    if (fsSync.existsSync(path.join(procPath, 'cmdline'))) {
      const rawCmd = await fs.readFile(path.join(procPath, 'cmdline'));
      volatiles.cmdline = redactCmdline(rawCmd.toString('utf8').replace(/\0/g, ' ').trim());
      volatiles.coverage.cmdline = 'captured';
    }
    if (fsSync.existsSync(path.join(procPath, 'status'))) {
      const rawStatus = await fs.readFile(path.join(procPath, 'status'), 'utf8');
      for (const line of rawStatus.split('\n')) {
        const idx = line.indexOf(':');
        if (idx > 0) volatiles.status[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
      }
      volatiles.coverage.status = 'captured';
    }
    const fdDir = path.join(procPath, 'fd');
    if (fsSync.existsSync(fdDir)) {
      const fds = await fs.readdir(fdDir);
      volatiles.totalFds = fds.length;
      volatiles.openFdsTruncated = fds.length > 50;
      for (const fd of fds.slice(0, 50)) {
        try {
          const link = await fs.readlink(path.join(fdDir, fd));
          volatiles.openFds.push({ fd: Number(fd), target: link });
        } catch { /* fd closed mid-read */ }
      }
      volatiles.coverage.openFds = volatiles.openFdsTruncated ? 'truncated' : 'captured';
    }
  } catch (err) {
    logger.warn(`Snapshot: error reading /proc/${p}: ${err.message}`);
    volatiles.captureError = err.message;
  }
  return volatiles;
}

async function streamSha256(filePath) {
  const hash = crypto.createHash('sha256');
  const stream = fsSync.createReadStream(filePath);
  for await (const chunk of stream) hash.update(chunk);
  return hash.digest('hex');
}

function allowedRootfsBases(options) {
  if (Array.isArray(options.allowedRootfsBases) && options.allowedRootfsBases.length > 0) {
    return options.allowedRootfsBases;
  }
  const env = process.env.VIGILANTE_SNAPSHOT_ROOTFS_BASE;
  if (env) return env.split(path.delimiter).filter(Boolean);
  return null;
}

/**
 * Inventory a container rootfs/overlay upper dir with caps.
 * No baseline exists, so every file is listed (baselineCompared:false);
 * errors/truncation set incomplete:true instead of sealing as clean.
 * A nonexistent rootfsDir throws; an absent one returns incomplete.
 */
export async function captureContainerDiff(rootfsDir, options = {}) {
  const caps = { ...SNAPSHOT_DIFF_CAPS, ...(options.caps || {}) };
  const manifest = [];
  const errors = [];
  let totalFiles = 0;
  let suspiciousCount = 0;
  let hashedBytes = 0;
  let incomplete = false;
  const noteError = (rel, message) => {
    incomplete = true;
    if (errors.length < caps.maxErrors) errors.push({ path: rel, error: message });
  };

  if (!rootfsDir) {
    return {
      rootfsDir: null,
      timestamp: new Date().toISOString(),
      incomplete: true,
      reason: 'no rootfsDir supplied; disk state was not captured',
      baselineCompared: false,
      summary: { totalFiles: 0, addedOrModified: 0, suspiciousFiles: 0 },
      files: [],
      errors: []
    };
  }
  if (!fsSync.existsSync(rootfsDir)) {
    throw new Error(`Cannot capture container diff: rootfsDir '${rootfsDir}' does not exist`);
  }
  const realRoot = fsSync.realpathSync(rootfsDir);
  const bases = allowedRootfsBases(options);
  let containment = 'unrestricted-operator-path';
  if (bases) {
    const ok = bases.some((base) => {
      try {
        const realBase = fsSync.realpathSync(base);
        return realRoot === realBase || realRoot.startsWith(realBase + path.sep);
      } catch { return false; }
    });
    if (!ok) {
      throw new Error(`rootfsDir '${rootfsDir}' is outside the allowed snapshot bases (${bases.join(', ')})`);
    }
    containment = 'allowlisted-base';
  }

  async function traverse(currentDir, relPath, depth) {
    if (depth > caps.maxDepth) {
      noteError(relPath, `max depth ${caps.maxDepth} exceeded`);
      return;
    }
    let entries;
    try {
      entries = await fs.readdir(currentDir, { withFileTypes: true });
    } catch (err) {
      noteError(relPath || '.', err.message);
      return;
    }
    for (const entry of entries) {
      const fullPath = path.join(currentDir, entry.name);
      const relative = relPath ? path.join(relPath, entry.name) : entry.name;
      if (entry.isSymbolicLink()) {
        // Never follow symlinks out of the tree; record, don't hash target.
        let target = null;
        try { target = await fs.readlink(fullPath); } catch { /* dangling */ }
        manifest.push({ path: relative, type: 'symlink', target, sha256: null, isWhiteout: entry.name.startsWith('.wh.'), isSuspicious: false });
        continue;
      }
      if (entry.isDirectory()) {
        await traverse(fullPath, relative, depth + 1);
        continue;
      }
      if (!entry.isFile()) continue;
      if (totalFiles >= caps.maxFiles) {
        noteError(relative, `max file count ${caps.maxFiles} exceeded; remaining files not inventoried`);
        return;
      }
      totalFiles++;
      try {
        const stat = await fs.stat(fullPath);
        const segments = relative.split(path.sep);
        const isSuspicious = segments[0] === 'tmp' ||
          (segments[0] === 'dev' && segments[1] === 'shm') ||
          entry.name.endsWith('.sh') || entry.name.endsWith('.elf');
        if (isSuspicious) suspiciousCount++;
        let sha256 = null;
        let hashSkipped = null;
        if (stat.size > caps.maxHashBytesPerFile) {
          hashSkipped = `file exceeds ${caps.maxHashBytesPerFile}-byte hash cap`;
          incomplete = true;
        } else if (hashedBytes + stat.size > caps.maxTotalHashBytes) {
          hashSkipped = 'total hash byte cap exceeded';
          incomplete = true;
        } else {
          sha256 = await streamSha256(fullPath);
          hashedBytes += stat.size;
        }
        manifest.push({
          path: relative,
          size: stat.size,
          sha256,
          ...(hashSkipped ? { hashSkipped } : {}),
          isWhiteout: entry.name.startsWith('.wh.'),
          isSuspicious,
          modifiedAt: stat.mtime.toISOString()
        });
      } catch (err) {
        noteError(relative, err.message);
      }
    }
  }

  await traverse(realRoot, '', 0);

  return {
    rootfsDir,
    timestamp: new Date().toISOString(),
    incomplete,
    baselineCompared: false,
    containment,
    summary: {
      totalFiles,
      addedOrModified: totalFiles,
      suspiciousFiles: suspiciousCount
    },
    files: manifest,
    errors
  };
}

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

/** Seal input: canonical JSON identity bound to content hash (B-28). */
function snapshotSealInput({ snapshotId, podName, containerId, pid, timestamp, sha256Seal, synthetic, incomplete }) {
  return canonicalJson({
    snapshotId, podName, containerId, pid: Number(pid), timestamp, sha256Seal,
    synthetic: Boolean(synthetic), incomplete: Boolean(incomplete)
  });
}

/**
 * Create a complete, cryptographically sealed container forensic snapshot bundle.
 * Synthetic volatiles are refused unless options.allowSynthetic, and then
 * the manifest/return are marked synthetic:true, runner:'none'.
 */
export async function createForensicsSnapshot(containerInfo = {}, options = {}) {
  const sealingKey = requireSnapshotSealingKey(options.sealingKey);
  const podName = containerInfo.podName || 'unknown-pod';
  const containerId = containerInfo.containerId || 'cid-' + crypto.randomBytes(4).toString('hex');
  const pid = containerInfo.pid ?? 1;

  // Capture first: fail closed before creating any bundle directory.
  const volatiles = await captureContainerVolatiles(pid, options);
  const synthetic = Boolean(volatiles.synthetic);
  const diffManifest = await captureContainerDiff(containerInfo.rootfsDir || '', options);
  const incomplete = Boolean(diffManifest.incomplete);

  const baseEvidenceDir = options.outputDir || path.join(getVigilanteEvidenceDir(), 'snapshots');
  await fs.mkdir(baseEvidenceDir, { recursive: true, mode: 0o700 });

  const timestamp = Date.now();
  const safePodName = sanitizePathComponent(podName);
  const safeContainerId = sanitizePathComponent(containerId).substring(0, 8);
  let snapshotId;
  let snapshotBundleDir;
  for (let attempt = 0; attempt < 5; attempt++) {
    snapshotId = `snapshot-${safePodName}-${safeContainerId}-${timestamp}-${crypto.randomBytes(3).toString('hex')}`;
    snapshotBundleDir = resolvePathInside(baseEvidenceDir, snapshotId);
    try {
      await fs.mkdir(snapshotBundleDir, { mode: 0o700 });
      break;
    } catch (err) {
      if (err.code !== 'EEXIST' || attempt === 4) throw err;
    }
  }
  // Symlink race check: bundle real path must stay inside evidence dir.
  const realBase = fsSync.realpathSync(baseEvidenceDir);
  const realBundle = fsSync.realpathSync(snapshotBundleDir);
  if (!realBundle.startsWith(realBase + path.sep)) {
    throw new Error('Snapshot bundle path escapes evidence directory');
  }

  await fs.writeFile(path.join(snapshotBundleDir, 'volatiles.json'), JSON.stringify(volatiles, null, 2), { encoding: 'utf8', mode: 0o600 });
  await fs.writeFile(path.join(snapshotBundleDir, 'disk_diff.json'), JSON.stringify(diffManifest, null, 2), { encoding: 'utf8', mode: 0o600 });

  const bundlePayload = Buffer.concat([
    Buffer.from(JSON.stringify(volatiles)),
    Buffer.from(JSON.stringify(diffManifest))
  ]);
  const sha256Seal = crypto.createHash('sha256').update(bundlePayload).digest('hex');
  const manifestTimestamp = new Date(timestamp).toISOString();
  const sealSignature = crypto.createHmac('sha256', sealingKey)
    .update(snapshotSealInput({ snapshotId, podName, containerId, pid, timestamp: manifestTimestamp, sha256Seal, synthetic, incomplete }))
    .digest('hex');

  const manifest = {
    snapshotId,
    podName,
    containerId,
    pid: Number(pid),
    timestamp: manifestTimestamp,
    sha256Seal,
    sealSignature,
    synthetic,
    ...(synthetic ? { runner: 'none' } : {}),
    incomplete,
    volatilesCount: volatiles.openFds.length,
    modifiedFilesCount: diffManifest.files.length,
    suspiciousFilesCount: diffManifest.summary.suspiciousFiles,
    filesIncluded: ['volatiles.json', 'disk_diff.json']
  };

  const manifestPath = path.join(snapshotBundleDir, 'manifest.json');
  await fs.writeFile(manifestPath, JSON.stringify(manifest, null, 2), { encoding: 'utf8', mode: 0o600 });

  logger.info('SNAPSHOT', `Created sealed forensics snapshot [${snapshotId}] (Seal: ${sha256Seal.substring(0, 16)}...)`);

  return {
    snapshotId,
    snapshotDir: snapshotBundleDir,
    manifestPath,
    sha256Seal,
    synthetic,
    ...(synthetic ? { runner: 'none' } : {}),
    incomplete,
    manifest
  };
}

/**
 * Verify cryptographic seal and integrity of a snapshot directory.
 * Binds manifest to directory name, counts, and pid (B-28).
 */
export async function verifySnapshotIntegrity(snapshotDir, options = {}) {
  const manifestPath = path.join(snapshotDir, 'manifest.json');
  const volatilesFile = path.join(snapshotDir, 'volatiles.json');
  const diffFile = path.join(snapshotDir, 'disk_diff.json');

  if (!fsSync.existsSync(manifestPath)) {
    return { valid: false, issue: 'Missing manifest.json' };
  }
  let manifest;
  let volatiles;
  let diffManifest;
  try {
    manifest = JSON.parse(await fs.readFile(manifestPath, 'utf8'));
    volatiles = JSON.parse(await fs.readFile(volatilesFile, 'utf8'));
    diffManifest = JSON.parse(await fs.readFile(diffFile, 'utf8'));
  } catch (err) {
    return { valid: false, issue: `Snapshot bundle is unreadable or corrupt: ${err.message}` };
  }

  const consistencyIssues = [];
  if (path.basename(path.resolve(snapshotDir)) !== manifest.snapshotId) {
    consistencyIssues.push('manifest snapshotId does not match bundle directory name');
  }
  if (Number(volatiles.pid) !== Number(manifest.pid)) {
    consistencyIssues.push('volatiles pid does not match manifest pid');
  }
  if (manifest.volatilesCount !== (volatiles.openFds || []).length) {
    consistencyIssues.push('volatilesCount does not match volatiles.json');
  }
  if (manifest.modifiedFilesCount !== (diffManifest.files || []).length) {
    consistencyIssues.push('modifiedFilesCount does not match disk_diff.json');
  }
  if (manifest.suspiciousFilesCount !== diffManifest.summary?.suspiciousFiles) {
    consistencyIssues.push('suspiciousFilesCount does not match disk_diff.json');
  }
  const expectedFiles = ['disk_diff.json', 'volatiles.json'];
  const listedFiles = [...(manifest.filesIncluded || [])].sort();
  if (JSON.stringify(listedFiles) !== JSON.stringify(expectedFiles)) {
    consistencyIssues.push('filesIncluded does not match bundle contents');
  }
  if (Boolean(volatiles.synthetic) !== Boolean(manifest.synthetic)) {
    consistencyIssues.push('synthetic marking does not match volatiles.json');
  }
  if (Boolean(diffManifest.incomplete) !== Boolean(manifest.incomplete)) {
    consistencyIssues.push('incomplete marking does not match disk_diff.json');
  }

  const payload = Buffer.concat([
    Buffer.from(JSON.stringify(volatiles)),
    Buffer.from(JSON.stringify(diffManifest))
  ]);
  const calculatedSeal = crypto.createHash('sha256').update(payload).digest('hex');
  const contentMatches = calculatedSeal === manifest.sha256Seal;

  const sealingKey = resolveSnapshotSealingKey(options.sealingKey);
  if (!sealingKey) {
    return {
      valid: false,
      issue: 'Snapshot sealing key is not configured: seal signature cannot be verified (set VIGILANTE_SNAPSHOT_KEY or snapshot.sealingKey in config.yaml)',
      snapshotId: manifest.snapshotId,
      expectedSeal: manifest.sha256Seal,
      calculatedSeal,
      podName: manifest.podName,
      timestamp: manifest.timestamp
    };
  }
  if (!manifest.sealSignature) {
    return {
      valid: false,
      issue: 'Snapshot manifest has no seal signature (legacy or forged bundle)',
      snapshotId: manifest.snapshotId,
      expectedSeal: manifest.sha256Seal,
      calculatedSeal,
      podName: manifest.podName,
      timestamp: manifest.timestamp
    };
  }
  const expectedSignature = crypto.createHmac('sha256', sealingKey)
    .update(snapshotSealInput({
      snapshotId: manifest.snapshotId,
      podName: manifest.podName,
      containerId: manifest.containerId,
      pid: manifest.pid,
      timestamp: manifest.timestamp,
      sha256Seal: calculatedSeal,
      synthetic: manifest.synthetic,
      incomplete: manifest.incomplete
    }))
    .digest('hex');
  const expectedBuf = Buffer.from(expectedSignature);
  const actualBuf = Buffer.from(String(manifest.sealSignature));
  const signatureMatches = expectedBuf.length === actualBuf.length && crypto.timingSafeEqual(expectedBuf, actualBuf);

  const valid = contentMatches && signatureMatches && consistencyIssues.length === 0;
  return {
    valid,
    issue: valid ? undefined
      : !contentMatches ? 'Content hash mismatch: snapshot contents do not match the seal'
      : !signatureMatches ? 'Seal signature verification failed: identity or contents were re-sealed without the key (pre-canonical-seal legacy bundles also fail here)'
      : `Bundle consistency check failed: ${consistencyIssues.join('; ')}`,
    snapshotId: manifest.snapshotId,
    expectedSeal: manifest.sha256Seal,
    calculatedSeal,
    podName: manifest.podName,
    timestamp: manifest.timestamp,
    synthetic: Boolean(manifest.synthetic),
    incomplete: Boolean(manifest.incomplete)
  };
}

/** List saved container snapshots in the evidence directory. */
export async function listSavedSnapshots(options = {}) {
  const baseEvidenceDir = options.outputDir || path.join(getVigilanteEvidenceDir(), 'snapshots');
  if (!fsSync.existsSync(baseEvidenceDir)) return [];

  const entries = await fs.readdir(baseEvidenceDir, { withFileTypes: true });
  const snapshots = [];
  for (const entry of entries) {
    if (entry.isDirectory() && entry.name.startsWith('snapshot-')) {
      const manifestPath = path.join(baseEvidenceDir, entry.name, 'manifest.json');
      if (fsSync.existsSync(manifestPath)) {
        try {
          snapshots.push(JSON.parse(await fs.readFile(manifestPath, 'utf8')));
        } catch (err) {
          logger.warn(`Snapshot: skipping corrupt manifest in ${entry.name}: ${err.message}`);
        }
      }
    }
  }
  const ts = (m) => {
    const t = new Date(m.timestamp).getTime();
    return Number.isFinite(t) ? t : -Infinity;
  };
  return snapshots.sort((a, b) => ts(b) - ts(a));
}
