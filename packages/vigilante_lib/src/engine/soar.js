import { execa } from 'execa';
import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { dump as yamlDump } from 'js-yaml';
import {
  getVigilanteContainmentsDir,
  ensureVigilanteConfig,
  getHostEvidenceDir,
  resolvePathInside
} from './config.js';
import { autoSignIfConfigured } from './gpg.js';
import { saveEvidenceFile } from './evidence.js';
import { logger } from '../utils/logger.js';

/**
 * Generate Kubernetes NetworkPolicy manifest to completely air-gap a pod
 * Accepts either (podName, namespace, options) or ({ podName, namespace, labels, ... })
 * @returns {string} NetworkPolicy YAML string
 */
export function generateQuarantineNetworkPolicy(arg1, arg2 = 'default', arg3 = {}) {
  let podName;
  let namespace = 'default';
  let options = {};

  if (typeof arg1 === 'object' && arg1 !== null) {
    podName = arg1.podName || arg1.name || 'target-pod';
    namespace = arg1.namespace || 'default';
    options = arg1;
  } else {
    podName = arg1 || 'target-pod';
    namespace = typeof arg2 === 'string' ? arg2 : 'default';
    options = typeof arg3 === 'object' && arg3 !== null ? arg3 : {};
  }

  const cleanPod = String(podName).toLowerCase().replace(/[^a-z0-9-]/g, '-');
  const policyName = `quarantine-${cleanPod}`;
  const matchLabels = options.labels || options.podLabels || { 'app.kubernetes.io/name': podName, app: cleanPod };

  const manifest = {
    apiVersion: 'networking.k8s.io/v1',
    kind: 'NetworkPolicy',
    metadata: {
      name: policyName,
      namespace,
      labels: {
        'vigilante.containment/quarantine': 'true',
        'vigilante.containment/target-pod': String(podName),
        'app.kubernetes.io/managed-by': 'vigilante-soar'
      },
      annotations: {
        'vigilante.io/quarantine-reason': options.reason || 'Active Threat Containment',
        'vigilante.io/isolated-at': new Date().toISOString()
      }
    },
    spec: {
      podSelector: {
        matchLabels
      },
      policyTypes: ['Ingress', 'Egress'],
      ingress: [],
      egress: []
    }
  };

  const yaml = yamlDump(manifest);
  return yaml;
}

/**
 * Honest containment statuses (R01): a record only claims ACTIVE when the
 * action was actually applied to the cluster/host. Anything recorded
 * without a live effect is STAGED (active: false, appliedToCluster: false)
 * — the manifest/rule exists on disk and can be applied later, but nothing
 * in the cluster or on the host changed. Callers must check
 * `appliedToCluster` (or `status`) rather than assuming a returned record
 * means the threat is contained.
 */

/**
 * Isolate a Kubernetes pod by applying a strict air-gap NetworkPolicy
 * Accepts ({ podName, namespace, reason }) or (podName, namespace, options)
 * @returns {Promise<Object>} Containment record: status 'ACTIVE' only when
 * the NetworkPolicy was actually applied (appliedToCluster true);
 * otherwise 'STAGED' with appliedToCluster false and applyError set.
 */
export async function isolatePod(arg1, arg2 = 'default', arg3 = {}) {
  await ensureVigilanteConfig();
  const containmentsDir = getVigilanteContainmentsDir();

  let podName;
  let namespace = 'default';
  let options = {};

  if (typeof arg1 === 'object' && arg1 !== null) {
    podName = arg1.podName || arg1.name || 'target-pod';
    namespace = arg1.namespace || 'default';
    options = arg1;
  } else {
    podName = arg1 || 'target-pod';
    namespace = typeof arg2 === 'string' ? arg2 : 'default';
    options = typeof arg3 === 'object' && arg3 !== null ? arg3 : {};
  }

  const manifestYaml = generateQuarantineNetworkPolicy(podName, namespace, options);
  const containmentId = `cont-${Date.now()}-${Math.random().toString(36).substring(2, 7)}`;
  const cleanPod = String(podName).toLowerCase().replace(/[^a-z0-9-]/g, '-');

  // Starts STAGED: the policy is recorded but nothing is contained until
  // kubectl apply succeeds. The old code stamped ACTIVE up front and left
  // it there when the apply failed, so the SOC saw "contained" while the
  // workload was untouched (R01).
  const record = {
    id: containmentId,
    containmentId,
    type: 'NETWORK_ISOLATION',
    target: podName,
    namespace,
    policyName: `quarantine-${cleanPod}`,
    policyYaml: manifestYaml,
    active: false,
    status: 'STAGED',
    stagedAt: new Date().toISOString(),
    isolatedAt: null,
    reason: options.reason || 'Active Threat Containment',
    appliedToCluster: false,
    executed: false
  };

  // Attempt kubectl apply if cluster reachable
  if (options.apply !== false) {
    try {
      await execa('kubectl', ['apply', '-f', '-'], {
        input: manifestYaml,
        timeout: 5000
      });
      record.appliedToCluster = true;
      record.executed = true;
      record.active = true;
      record.status = 'ACTIVE';
      record.isolatedAt = new Date().toISOString();
      logger.info('SOAR', `Applied isolation NetworkPolicy ${record.policyName} in ${namespace}`);
    } catch (err) {
      record.applyError = err.message;
      logger.warn('SOAR', `Could not apply NetworkPolicy via kubectl (staged locally): ${err.message}`);
    }
  }

  // Persist containment record
  const recordFile = path.join(containmentsDir, `${containmentId}.json`);
  await fs.writeFile(recordFile, JSON.stringify(record, null, 2), 'utf8');

  // Save signed evidence
  try {
    await saveEvidenceFile('containments', namespace, `${containmentId}.json`, JSON.stringify(record, null, 2));
    await autoSignIfConfigured(path.join(getHostEvidenceDir('containments', namespace), `${containmentId}.json`));
  } catch (evErr) {
    logger.warn('SOAR', `Failed to sign containment evidence: ${evErr.message}`);
  }

  return record;
}

/**
 * Freeze a pod or container execution while preserving memory
 * Accepts ({ podName, namespace, reason }) or (podName, namespace, options)
 * @returns {Promise<Object>} Staged-only record (R01): no live freeze
 * mechanism exists in this engine, so the record is always STAGED with
 * appliedToCluster false — the pod was NOT frozen. Callers must not treat
 * a returned record as a completed freeze.
 */
export async function freezePod(arg1, arg2 = 'default', arg3 = {}) {
  await ensureVigilanteConfig();
  const containmentsDir = getVigilanteContainmentsDir();

  let podName;
  let namespace = 'default';
  let options = {};

  if (typeof arg1 === 'object' && arg1 !== null) {
    podName = arg1.podName || arg1.name || 'target-pod';
    namespace = arg1.namespace || 'default';
    options = arg1;
  } else {
    podName = arg1 || 'target-pod';
    namespace = typeof arg2 === 'string' ? arg2 : 'default';
    options = typeof arg3 === 'object' && arg3 !== null ? arg3 : {};
  }

  const containmentId = `cont-freeze-${Date.now()}-${Math.random().toString(36).substring(2, 7)}`;
  const record = {
    id: containmentId,
    containmentId,
    type: 'CONTAINER_FREEZE',
    target: podName,
    namespace,
    active: false,
    status: 'STAGED',
    stagedAt: new Date().toISOString(),
    reason: options.reason || 'Cryptominer / High Severity Malicious Execution',
    appliedToCluster: false,
    executed: false,
    note: 'Freeze requested and recorded only: no live freeze mechanism is implemented, the pod was NOT frozen.'
  };

  const recordFile = path.join(containmentsDir, `${containmentId}.json`);
  await fs.writeFile(recordFile, JSON.stringify(record, null, 2), 'utf8');
  return record;
}

/**
 * Apply local firewall or Kubernetes egress block on a malicious IP address
 * Accepts ({ ip, reason }) or (ip, options)
 * @returns {Promise<Object>} Staged-only record (R01): the iptables rule is
 * rendered but never executed by this engine, so the record is always
 * STAGED with appliedToCluster false — the IP was NOT blocked. The IP is
 * validated with net.isIP and rejected before any record is written.
 */
export async function blockIp(arg1, arg2 = {}) {
  await ensureVigilanteConfig();
  const containmentsDir = getVigilanteContainmentsDir();

  let ipAddress;
  let options = {};

  if (typeof arg1 === 'object' && arg1 !== null) {
    ipAddress = arg1.ip || arg1.target || '127.0.0.1';
    options = arg1;
  } else {
    ipAddress = arg1 || '127.0.0.1';
    options = typeof arg2 === 'object' && arg2 !== null ? arg2 : {};
  }

  // Fail closed: the old code interpolated the caller-supplied IP into an
  // iptables string with no validation. An invalid IP is rejected before
  // any record is written; argv-array execution (never shell) applies when
  // a real block is ever implemented.
  if (!net.isIP(String(ipAddress))) {
    throw new Error(`Invalid IP address '${ipAddress}': blockIp requires a valid IPv4 or IPv6 address`);
  }

  const containmentId = `cont-ip-${Date.now()}-${Math.random().toString(36).substring(2, 7)}`;
  const record = {
    id: containmentId,
    containmentId,
    type: 'IP_BLOCK',
    target: ipAddress,
    active: false,
    status: 'STAGED',
    stagedAt: new Date().toISOString(),
    reason: options.reason || 'Malicious C2 / Port Scan Source',
    iptablesRule: `iptables -I INPUT -s ${ipAddress} -j DROP`,
    appliedToCluster: false,
    executed: false,
    note: 'IP block requested and recorded only: the iptables rule was rendered, never executed — the IP was NOT blocked.'
  };

  const recordFile = path.join(containmentsDir, `${containmentId}.json`);
  await fs.writeFile(recordFile, JSON.stringify(record, null, 2), 'utf8');
  return record;
}

/**
 * Generate remediation action to quarantine or disable a compromised account
 * Accepts ({ accountName, namespace, reason }) or (accountName, namespace, options)
 * @returns {Promise<Object>} Staged-only record (R01): no account
 * revocation is performed by this engine, so the record is always STAGED
 * with appliedToCluster false — the account was NOT revoked.
 */
export async function quarantineAccount(arg1, arg2 = 'default', arg3 = {}) {
  await ensureVigilanteConfig();
  const containmentsDir = getVigilanteContainmentsDir();

  let accountName;
  let namespace = 'default';
  let options = {};

  if (typeof arg1 === 'object' && arg1 !== null) {
    accountName = arg1.accountName || arg1.username || 'target-account';
    namespace = arg1.namespace || arg1.domain || 'default';
    options = arg1;
  } else {
    accountName = arg1 || 'target-account';
    namespace = typeof arg2 === 'string' ? arg2 : 'default';
    options = typeof arg3 === 'object' && arg3 !== null ? arg3 : {};
  }

  const containmentId = `cont-acct-${Date.now()}-${Math.random().toString(36).substring(2, 7)}`;
  const record = {
    id: containmentId,
    containmentId,
    type: 'ACCOUNT_QUARANTINE',
    target: accountName,
    namespace,
    active: false,
    status: 'STAGED',
    stagedAt: new Date().toISOString(),
    reason: options.reason || 'Compromised Token / Lateral Movement Credentials',
    appliedToCluster: false,
    executed: false,
    note: 'Account quarantine requested and recorded only: no account revocation was performed — the account was NOT revoked.'
  };

  const recordFile = path.join(containmentsDir, `${containmentId}.json`);
  await fs.writeFile(recordFile, JSON.stringify(record, null, 2), 'utf8');
  return record;
}

/**
 * List containment records from the evidence vault
 * @returns {Promise<Array<Object>>} All non-released records, with `active`
 * derived honestly (R01): a record is active only when it claims an applied
 * status (not STAGED/RELEASED) AND its appliedToCluster flag is not false.
 * Records written before this fix that claim ACTIVE without an
 * appliedToCluster false are shown as active; staged records (active false)
 * are included so staged work is visible, not hidden.
 */
export async function listActiveContainments() {
  await ensureVigilanteConfig();
  const containmentsDir = getVigilanteContainmentsDir();

  try {
    const files = await fs.readdir(containmentsDir);
    const records = [];
    for (const f of files) {
      if (f.endsWith('.json')) {
        try {
          const raw = await fs.readFile(path.join(containmentsDir, f), 'utf8');
          const parsed = JSON.parse(raw);
          // Honest normalization (R01): never force-mark a record active.
          // A staged record (never applied) stays inactive even though it
          // is listed; a record is active only when it claims an applied
          // status and was not recorded as unapplied.
          parsed.active = parsed.active !== false
            && parsed.status !== 'RELEASED'
            && parsed.status !== 'STAGED'
            && parsed.appliedToCluster !== false;
          records.push(parsed);
        } catch {
          // ignore corrupted file
        }
      }
    }
    return records.sort((a, b) => new Date(b.isolatedAt || b.blockedAt || b.stagedAt || 0) - new Date(a.isolatedAt || a.blockedAt || a.stagedAt || 0));
  } catch (err) {
    logger.warn('SOAR', `Failed to list containments: ${err.message}`);
    return [];
  }
}

/**
 * Release an active containment (rollback NetworkPolicy or unblock)
 * @param {string} containmentId
 * @returns {Promise<Object>} { success, record, error? } — success only
 *   when the NetworkPolicy delete is confirmed (or never applied);
 *   on failure the record keeps its prior status/active (V46).
 */
export async function releaseContainment(containmentId) {
  await ensureVigilanteConfig();
  const containmentsDir = getVigilanteContainmentsDir();
  // The record file must stay inside the containments directory: an id with
  // '../' would otherwise read, weaponize (kubectl delete from file values),
  // and overwrite an arbitrary JSON file. Legitimate ids are 'cont-…' slugs.
  const recordFile = resolvePathInside(containmentsDir, `${containmentId}.json`);

  if (!fsSync.existsSync(recordFile)) {
    throw new Error(`Containment record '${containmentId}' not found.`);
  }

  const raw = await fs.readFile(recordFile, 'utf8');
  const record = JSON.parse(raw);

  // V46: release must be honest. The old code swallowed a failed
  // NetworkPolicy delete and still stamped RELEASED / success:true, so
  // the SOC believed a pod was un-quarantined while the policy (or an
  // unknown cluster state) remained. Only a confirmed delete (or a
  // record that was never applied) may be reported released.
  const wasApplied = record.appliedToCluster === true || record.status === 'ACTIVE';
  // Only an applied containment has a NetworkPolicy to delete. A STAGED
  // record carries policyName/namespace (the would-be policy) but was
  // never applied, so attempting a cluster delete for it can only fail
  // spuriously (e.g. no cluster reachable) and block an honest local
  // release. Gate the delete on wasApplied; V46 honesty is preserved
  // for applied records below.
  if (wasApplied && record.policyName && record.namespace) {
    // Positional kubectl args from a record file: reject flag-shaped
    // values instead of letting them be parsed as kubectl flags.
    if (String(record.policyName).startsWith('-') || String(record.namespace).startsWith('-')) {
      record.releaseError = 'Invalid policyName/namespace in containment record';
      await fs.writeFile(recordFile, JSON.stringify(record, null, 2), 'utf8');
      return { success: false, error: record.releaseError, record };
    }
    try {
      await execa('kubectl', ['delete', 'networkpolicy', record.policyName, '-n', record.namespace, '--ignore-not-found=true'], { timeout: 5000 });
      logger.info('SOAR', `Removed isolation NetworkPolicy ${record.policyName}`);
    } catch (err) {
      logger.warn('SOAR', `Could not delete NetworkPolicy: ${err.message}`);
      record.releaseError = err.message;
      record.releaseAttemptedAt = new Date().toISOString();
      // Status/active unchanged: containment is NOT released.
      await fs.writeFile(recordFile, JSON.stringify(record, null, 2), 'utf8');
      return { success: false, error: `Failed to delete NetworkPolicy ${record.policyName}: ${err.message}`, record };
    }
  } else if (wasApplied) {
    // Applied but no policy coordinates recorded: release cannot be
    // verified, so do not claim it.
    record.releaseError = 'Containment was applied but no policyName/namespace is recorded; release cannot be verified';
    record.releaseAttemptedAt = new Date().toISOString();
    await fs.writeFile(recordFile, JSON.stringify(record, null, 2), 'utf8');
    return { success: false, error: record.releaseError, record };
  }
  // Staged (never applied) records release locally: nothing to delete.

  record.status = 'RELEASED';
  record.active = false;
  record.appliedToCluster = false;
  delete record.releaseError;
  record.releasedAt = new Date().toISOString();

  await fs.writeFile(recordFile, JSON.stringify(record, null, 2), 'utf8');
  return { success: true, record };
}
