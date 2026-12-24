import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import {
  ensureVigilanteConfig,
  getVigilanteInstancesDir,
  getInstanceDir,
  getInstanceCertsDir,
  getInstanceValuesDir,
  getInstanceLogsDir,
  sanitizePathComponent,
  assertPathStrictlyInside
} from './config.js';
import { listK3dClusters, deleteK3dCluster, listK3sClusters, deleteCluster as deleteClusterEngine } from './cluster.js';
import { logger } from '../utils/logger.js';

/**
 * Ensure all subdirectories for a specific k3d instance exist
 * @param {string} [instanceName='vigilante-dev']
 * @returns {Promise<{ instanceDir: string, certsDir: string, valuesDir: string, logsDir: string }>}
 */
export async function ensureInstanceDirs(instanceName = 'vigilante-dev') {
  await ensureVigilanteConfig();
  const safeName = sanitizePathComponent(instanceName || 'vigilante-dev');
  const instanceDir = getInstanceDir(safeName);
  const certsDir = getInstanceCertsDir(safeName);
  const valuesDir = getInstanceValuesDir(safeName);
  const logsDir = getInstanceLogsDir(safeName);

  await fs.mkdir(instanceDir, { recursive: true });
  await fs.mkdir(certsDir, { recursive: true });
  await fs.mkdir(valuesDir, { recursive: true });
  await fs.mkdir(logsDir, { recursive: true });

  return { instanceDir, certsDir, valuesDir, logsDir };
}

/**
 * Synchronously ensure instance directories exist
 * @param {string} [instanceName='vigilante-dev']
 * @returns {{ instanceDir: string, certsDir: string, valuesDir: string, logsDir: string }}
 */
export function ensureInstanceDirsSync(instanceName = 'vigilante-dev') {
  const safeName = sanitizePathComponent(instanceName || 'vigilante-dev');
  const instanceDir = getInstanceDir(safeName);
  const certsDir = getInstanceCertsDir(safeName);
  const valuesDir = getInstanceValuesDir(safeName);
  const logsDir = getInstanceLogsDir(safeName);

  try {
    if (!fsSync.existsSync(instanceDir)) fsSync.mkdirSync(instanceDir, { recursive: true });
    if (!fsSync.existsSync(certsDir)) fsSync.mkdirSync(certsDir, { recursive: true });
    if (!fsSync.existsSync(valuesDir)) fsSync.mkdirSync(valuesDir, { recursive: true });
    if (!fsSync.existsSync(logsDir)) fsSync.mkdirSync(logsDir, { recursive: true });
  } catch (err) {
    // Ignore sync fallback error
  }

  return { instanceDir, certsDir, valuesDir, logsDir };
}

/**
 * Save or update instance metadata in instance.json
 * @param {string} instanceName
 * @param {Object} metadata
 * @returns {Promise<string>} Path to instance.json
 */
// instance.json updates are read-modify-write. Without serialization,
// concurrent writers all read the same starting state and the last write
// wins wholesale (8 concurrent namespace records left exactly 1
// survivor). A per-instance promise chain serializes the writers in
// this process; the *Unlocked core is what nested callers use while
// already holding the chain.
const instanceWriteChains = new Map();

// Diagnostic for tests: how many per-instance write chains are currently
// held (M-instances — the map must drain to 0 once writers settle).
export function getInstanceWriteChainCount() {
  return instanceWriteChains.size;
}

function withInstanceWriteLock(instanceName, fn) {
  const key = sanitizePathComponent(instanceName || 'vigilante-dev');
  const prev = instanceWriteChains.get(key) || Promise.resolve();
  const run = prev.then(fn, fn);
  const settled = run.catch(() => {});
  instanceWriteChains.set(key, settled);
  // M-instances: evict the chain entry once it settles so the map does
  // not grow one key per instance ever touched. The identity check keeps
  // a chain queued behind this one from being deleted early.
  settled.then(() => {
    if (instanceWriteChains.get(key) === settled) instanceWriteChains.delete(key);
  });
  return run;
}

export async function saveInstanceMetadata(instanceName = 'vigilante-dev', metadata = {}) {
  return withInstanceWriteLock(instanceName, () => saveInstanceMetadataUnlocked(instanceName, metadata));
}

async function saveInstanceMetadataUnlocked(instanceName = 'vigilante-dev', metadata = {}) {
  const { instanceDir } = await ensureInstanceDirs(instanceName);
  const metadataPath = path.join(instanceDir, 'instance.json');

  let existing = {};
  try {
    const raw = await fs.readFile(metadataPath, 'utf8');
    existing = JSON.parse(raw);
  } catch {
    existing = { createdAt: new Date().toISOString() };
  }

  const merged = {
    ...existing,
    ...metadata,
    instanceName: sanitizePathComponent(instanceName || 'axonwall-k3s'),
    clusterName: metadata.clusterName || instanceName || 'axonwall-k3s',
    provider: metadata.provider || existing.provider || 'k3s',
    updatedAt: new Date().toISOString()
  };

  // M-instances: write atomically (tmp file + rename) so a kill mid-write
  // cannot leave a torn instance.json behind; a torn file made
  // loadInstanceMetadata return null and listInstances fabricate a
  // default record for a real instance.
  const tmpPath = `${metadataPath}.tmp-${process.pid}`;
  try {
    await fs.writeFile(tmpPath, JSON.stringify(merged, null, 2), 'utf8');
    await fs.rename(tmpPath, metadataPath);
  } catch (err) {
    await fs.unlink(tmpPath).catch(() => {});
    throw err;
  }
  logger.info('INSTANCES:SAVE_META', `Saved metadata for instance '${instanceName}' at ${metadataPath}`);
  return metadataPath;
}

/**
 * Load instance metadata from instance.json
 * @param {string} instanceName
 * @returns {Promise<Object|null>}
 */
export async function loadInstanceMetadata(instanceName = 'vigilante-dev') {
  const safeName = sanitizePathComponent(instanceName || 'vigilante-dev');
  const metadataPath = path.join(getInstanceDir(safeName), 'instance.json');

  try {
    const raw = await fs.readFile(metadataPath, 'utf8');
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

/**
 * Record a deployment of modules to a specific namespace
 * @param {string} [instanceName='vigilante-dev']
 * @param {string} [namespace='default']
 * @param {string[]} [modules=[]]
 * @param {Object} [extra={}]
 */
export async function recordNamespaceDeployment(instanceName = 'vigilante-dev', namespace = 'default', modules = [], extra = {}) {
  return withInstanceWriteLock(instanceName, async () => {
    const meta = (await loadInstanceMetadata(instanceName)) || {};
    const currentNamespaces = meta.namespaces || {};

    currentNamespaces[namespace] = {
      modules,
      ...extra,
      updatedAt: new Date().toISOString()
    };

    await saveInstanceMetadataUnlocked(instanceName, {
      ...meta,
      namespaces: currentNamespaces
    });

    logger.info('INSTANCES:NAMESPACE_DEPLOY', `Recorded deployment of [${modules.join(', ')}] in namespace '${namespace}' on instance '${instanceName}'`);
  });
}

/**
 * Get all namespaces and their installed modules on an instance
 * @param {string} [instanceName='vigilante-dev']
 * @returns {Promise<Record<string, { modules: string[], updatedAt?: string }>>}
 */
export async function getDeployedNamespaces(instanceName = 'vigilante-dev') {
  const meta = await loadInstanceMetadata(instanceName);
  return meta?.namespaces || {};
}

/**
 * Remove a namespace record from instance metadata
 * @param {string} [instanceName='vigilante-dev']
 * @param {string} [namespace='default']
 */
export async function removeNamespaceDeployment(instanceName = 'vigilante-dev', namespace = 'default') {
  return withInstanceWriteLock(instanceName, async () => {
    const meta = (await loadInstanceMetadata(instanceName)) || {};
    if (meta.namespaces && meta.namespaces[namespace]) {
      delete meta.namespaces[namespace];
      await saveInstanceMetadataUnlocked(instanceName, meta);
      logger.info('INSTANCES:NAMESPACE_REMOVE', `Removed namespace '${namespace}' metadata from instance '${instanceName}'`);
    }
  });
}

/**
 * List all Vigilante k3d instances and cross-reference with live clusters
 * @returns {Promise<Array<Object>>}
 */
export async function listInstances() {
  await ensureVigilanteConfig();
  const instancesDir = getVigilanteInstancesDir();
  const instances = [];

  let liveClusters = [];
  try {
    const [k3dList, k3sList] = await Promise.all([
      listK3dClusters(),
      listK3sClusters()
    ]);
    liveClusters = [...k3dList, ...k3sList];
  } catch {
    liveClusters = [];
  }

  try {
    const entries = await fs.readdir(instancesDir, { withFileTypes: true });

    for (const entry of entries) {
      if (!entry.isDirectory()) continue;
      const instanceName = entry.name;
      const instancePath = path.join(instancesDir, instanceName);
      const certsDir = path.join(instancePath, 'certs');
      const valuesDir = path.join(instancePath, 'values');

      // Check metadata. A-19: a missing/torn instance.json must not be
      // papered over with fabricated defaults (ip 127.0.0.1, invented
      // domain/ports/provider) presented as real instance data. Unknown
      // fields are null and the record is marked honestly.
      let meta = null;
      let metadataStatus = 'ok';
      let metadataError = null;
      try {
        const raw = await fs.readFile(path.join(instancePath, 'instance.json'), 'utf8');
        meta = JSON.parse(raw);
        if (!meta || typeof meta !== 'object' || Array.isArray(meta)) {
          metadataStatus = 'corrupt';
          metadataError = 'instance.json did not contain a metadata object';
          meta = null;
        }
      } catch (err) {
        metadataStatus = err.code === 'ENOENT' ? 'missing' : 'corrupt';
        metadataError = err.message;
        meta = null;
      }

      const clusterName = meta?.clusterName || null;
      const provider = meta?.provider || null;
      // M3: the old match also accepted ANY k3s live entry for ANY k3s
      // instance (`provider === 'k3s' && c.provider === 'k3s'`), so the
      // host's single synthetic k3s entry made every k3s instance report
      // the same cluster status. Match by name only, like k3d: an
      // instance whose clusterName is not a live cluster reports
      // 'not_created', even when the host k3s service is running under a
      // different name. With no readable metadata the cluster name is
      // unknown, so the status is 'unknown', not a guessed 'not_created'.
      const matchingCluster = clusterName
        ? liveClusters.find(c => c.name === clusterName)
        : null;

      // Check certs
      let hasCerts = false;
      try {
        const certFiles = await fs.readdir(certsDir);
        hasCerts = certFiles.some(f => f.endsWith('.pem'));
      } catch {
        hasCerts = false;
      }

      let k3dStatus = clusterName ? 'not_created' : 'unknown';
      let serversRunning = clusterName ? 0 : null;
      let serversCount = clusterName ? 0 : null;
      let agentsCount = clusterName ? 0 : null;

      if (matchingCluster) {
        serversRunning = matchingCluster.serversRunning || 0;
        serversCount = matchingCluster.serversCount || 0;
        agentsCount = matchingCluster.agentsCount || 0;
        k3dStatus = serversRunning > 0 ? 'running' : 'stopped';
      }

      instances.push({
        instanceName,
        clusterName,
        provider,
        instanceDir: instancePath,
        certsDir,
        valuesDir,
        hasCerts,
        k3dStatus,
        clusterStatus: k3dStatus,
        serversRunning,
        serversCount,
        agentsCount,
        domain: meta?.domain ?? null,
        ip: meta?.ip ?? null,
        httpPort: meta?.httpPort ?? null,
        httpsPort: meta?.httpsPort ?? null,
        modules: meta?.modules ?? null,
        createdAt: meta?.createdAt || null,
        updatedAt: meta?.updatedAt || null,
        // Honesty markers: 'ok' | 'missing' | 'corrupt'. synthetic=true
        // means this record's metadata fields are unknown placeholders
        // (nulls), not measured/configured values.
        metadataStatus,
        metadataError,
        synthetic: metadataStatus !== 'ok',
        recordComplete: metadataStatus === 'ok'
      });
    }
  } catch (err) {
    logger.warn('INSTANCES:LIST', `Failed to read instances directory: ${err.message}`);
  }

  return instances;
}

/**
 * Delete a Vigilante instance and its associated files and cluster (k3d or k3s).
 *
 * A-19: the instance directory (record, certs, values needed to retry) is
 * removed only when the cluster outcome allows it: cluster deleted, cluster
 * already absent ('not_found'), cluster deletion explicitly skipped
 * (deleteCluster:false), or the caller explicitly forces it
 * (force:true). When cluster deletion failed ('error') or did not happen
 * ('not_deleted', or any unexpected status), the directory is KEPT, the
 * result is success:false with removedInstanceDir:false /
 * keptInstanceDir:true / retryable:true, and the failure is surfaced in
 * `error` — previously the dir was rm'd regardless, destroying the record
 * needed to retry teardown of a still-live cluster.
 *
 * @param {string} instanceName
 * @param {Object} [options]
 * @param {boolean} [options.deleteCluster=true]
 * @param {boolean} [options.force=false] - Remove the instance dir even if cluster deletion failed/did not happen
 * @param {Function} [options.onLog]
 * @returns {Promise<{ success: boolean, instanceName: string, deletedCluster: boolean, clusterStatus: string, removedInstanceDir: boolean, keptInstanceDir: boolean, retryable: boolean, forced: boolean, error?: string }>}
 */
export async function deleteInstance(instanceName = 'vigilante-dev', {
  deleteCluster = true,
  force = false,
  onLog = null
} = {}) {
  // M-instances: deletion previously bypassed the write lock, so a
  // concurrent save could resurrect metadata for a deleted instance (or
  // a delete could remove the dir while a save was mid-write). Serialize
  // with the other writers for this instance.
  const safeName = sanitizePathComponent(instanceName || 'vigilante-dev');
  return withInstanceWriteLock(safeName, () => deleteInstanceUnlocked(safeName, { deleteCluster, force, onLog }));
}

async function deleteInstanceUnlocked(safeName, { deleteCluster = true, force = false, onLog = null } = {}) {
  const instancePath = getInstanceDir(safeName);
  // Defense in depth: never recursively delete the instances root itself or
  // anything outside it, regardless of how instancePath was derived.
  assertPathStrictlyInside(getVigilanteInstancesDir(), instancePath);

  let deletedCluster = false;
  let clusterStatus = 'skipped';
  let removedInstanceDir = false;
  const errors = [];

  if (deleteCluster) {
    try {
      const meta = await loadInstanceMetadata(safeName);
      const provider = meta?.provider || 'k3s';
      if (onLog) onLog(`Tearing down ${provider.toUpperCase()} cluster '${safeName}'...`);
      const clusterResult = await deleteClusterEngine(safeName, { provider, onLog });
      clusterStatus = clusterResult.status;
      deletedCluster = clusterResult.status === 'deleted';
    } catch (err) {
      clusterStatus = 'error';
      errors.push(`cluster deletion failed: ${err.message}`);
      logger.warn('INSTANCES:DELETE_CLUSTER', `Could not delete cluster '${safeName}': ${err.message}`);
    }
  }

  // Gate directory removal on the cluster outcome (A-19).
  const clusterOutcomeAllowsRemoval =
    !deleteCluster || clusterStatus === 'deleted' || clusterStatus === 'not_found';
  const forced = Boolean(force) && !clusterOutcomeAllowsRemoval;
  let keptInstanceDir = false;

  if (!clusterOutcomeAllowsRemoval && !force) {
    keptInstanceDir = true;
    if (clusterStatus === 'not_deleted') {
      errors.push(`cluster '${safeName}' was not deleted (status: not_deleted); instance directory kept for retry (pass force:true to remove local state anyway)`);
    } else if (clusterStatus !== 'error') {
      errors.push(`cluster deletion did not complete (status: ${clusterStatus}); instance directory kept for retry (pass force:true to remove local state anyway)`);
    } else {
      errors.push('instance directory kept for retry (pass force:true to remove local state anyway)');
    }
    if (onLog) onLog(`Keeping instance directory at ${instancePath}: cluster deletion did not complete (status: ${clusterStatus}).`);
    logger.warn('INSTANCES:DELETE_KEPT', `Kept instance directory ${instancePath} after cluster status '${clusterStatus}'`);
  } else {
    if (forced) {
      errors.push(`cluster '${safeName}' was not deleted (status: ${clusterStatus}); instance directory force-removed at caller request`);
      if (onLog) onLog(`Force-removing instance directory at ${instancePath} despite cluster status '${clusterStatus}'...`);
    }
    try {
      if (onLog) onLog(`Removing instance directory at ${instancePath}...`);
      await fs.rm(instancePath, { recursive: true, force: true });
      removedInstanceDir = true;
      logger.info('INSTANCES:DELETE', `Deleted instance files at ${instancePath}`);
    } catch (err) {
      keptInstanceDir = true;
      errors.push(`instance directory removal failed: ${err.message}`);
      logger.warn('INSTANCES:DELETE_DIR', `Could not remove instance directory: ${err.message}`);
    }
  }

  const result = {
    success: errors.length === 0,
    instanceName: safeName,
    deletedCluster,
    clusterStatus,
    removedInstanceDir,
    keptInstanceDir,
    retryable: keptInstanceDir,
    forced
  };
  if (errors.length > 0) result.error = errors.join('; ');
  return result;
}
