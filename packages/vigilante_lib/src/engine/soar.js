import { execa } from 'execa';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { dump as yamlDump } from 'js-yaml';
import {
  getVigilanteContainmentsDir,
  ensureVigilanteConfig,
  getHostEvidenceDir,
  resolvePathInside,
  isValidDnsLabel
} from './config.js';
import { autoSignIfConfigured } from './gpg.js';
import { saveEvidenceFile } from './evidence.js';
import { logger } from '../utils/logger.js';
import {
  getKubeExecutionEnv,
  resolveClusterContext,
  validateCtxArgs,
  KUBECTL_TIMEOUT_MS
} from './k8s.js';

/**
 * SOAR containment honesty (R01 + AB-1/AB-2/AB-3):
 * - isolatePod REQUIRES clusterName + provider, resolves the context
 *   fail-closed (never ambient), reads the target pod's REAL labels,
 *   refuses ambiguous selectors, applies on that context, and stamps
 *   ACTIVE only after verifying the policy selects exactly that pod
 *   (by UID). Anything else is STAGED/UNVERIFIED, never ACTIVE.
 * - The record persists clusterName/provider/context/podUid/selector;
 *   release acts only on the recorded cluster and verifies absence.
 * - Records are schema-validated, written atomically at 0600, IDs are
 *   crypto-random, corrupt records are surfaced (not dropped), and
 *   the evidence-signing outcome is recorded in the record.
 * CNI enforcement of NetworkPolicy cannot be verified from here; an
 * ACTIVE record means "policy verified to select exactly the target
 * pod on the recorded cluster", with cniEnforcement:'unverified'.
 */

const RECORD_TYPES = new Set(['NETWORK_ISOLATION', 'CONTAINER_FREEZE', 'IP_BLOCK', 'ACCOUNT_QUARANTINE']);
const RECORD_STATUSES = new Set(['STAGED', 'ACTIVE', 'UNVERIFIED', 'RELEASED']);
const POD_NAME_RE = /^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$/;

function newContainmentId(prefix = 'cont') {
  return `${prefix}-${crypto.randomBytes(12).toString('hex')}`;
}

function cleanPodName(podName) {
  return String(podName).toLowerCase().replace(/[^a-z0-9-]/g, '-').replace(/^-+|-+$/g, '');
}

export function quarantinePolicyName(podName) {
  return `quarantine-${cleanPodName(podName)}`;
}

/** Atomic 0600 record write (AB-3): tmp file in-dir + rename. */
export async function writeContainmentRecord(recordFile, record) {
  const dir = path.dirname(recordFile);
  await fs.mkdir(dir, { recursive: true, mode: 0o700 });
  const tmp = path.join(dir, `.${path.basename(recordFile)}.${crypto.randomBytes(6).toString('hex')}.tmp`);
  await fs.writeFile(tmp, JSON.stringify(record, null, 2), { encoding: 'utf8', mode: 0o600 });
  await fs.rename(tmp, recordFile);
  await fs.chmod(recordFile, 0o600).catch(() => {});
}

/**
 * Schema validation for containment records (AB-3). Returns
 * { valid, errors[] }. An ACTIVE/applied NETWORK_ISOLATION must carry
 * the full binding (cluster/provider/context/policy/namespace/
 * podUid/selector) and its policyName must recompute from the target
 * — a tampered record cannot aim release at an arbitrary policy.
 */
export function validateContainmentRecord(record, expectedId = null) {
  const errors = [];
  if (!record || typeof record !== 'object' || Array.isArray(record)) {
    return { valid: false, errors: ['record is not an object'] };
  }
  const id = record.containmentId || record.id;
  if (typeof id !== 'string' || !/^cont-[A-Za-z0-9-]+$/.test(id)) errors.push('containmentId missing/malformed');
  if (expectedId && id !== expectedId) errors.push(`containmentId '${id}' does not match file '${expectedId}'`);
  if (record.id && record.containmentId && record.id !== record.containmentId) errors.push('id/containmentId mismatch');
  if (!RECORD_TYPES.has(record.type)) errors.push(`unknown type '${record.type}'`);
  if (!RECORD_STATUSES.has(record.status)) errors.push(`unknown status '${record.status}'`);
  if (typeof record.target !== 'string' || !record.target || record.target.startsWith('-')) {
    errors.push('target missing or flag-shaped');
  }
  if (record.namespace !== undefined && record.namespace !== null && !isValidDnsLabel(record.namespace)) {
    errors.push(`namespace '${record.namespace}' is not a DNS label`);
  }
  if (record.provider !== undefined && record.provider !== null && !['k3s', 'k3d'].includes(record.provider)) {
    errors.push(`provider '${record.provider}' invalid`);
  }
  if (record.selector !== undefined && record.selector !== null) {
    if (typeof record.selector !== 'object' || Array.isArray(record.selector) ||
        Object.entries(record.selector).some(([k, v]) => typeof k !== 'string' || typeof v !== 'string')) {
      errors.push('selector must be a string->string label map');
    }
  }
  const applied = record.appliedToCluster === true || record.status === 'ACTIVE';
  if (record.type === 'NETWORK_ISOLATION') {
    if (record.policyName !== undefined && record.policyName !== quarantinePolicyName(record.target || '')) {
      errors.push('policyName does not recompute from target');
    }
    if (applied) {
      for (const field of ['clusterName', 'provider', 'context', 'policyName', 'namespace', 'podUid']) {
        if (!record[field]) errors.push(`applied isolation missing ${field}`);
      }
      if (!record.selector || Object.keys(record.selector).length === 0) {
        errors.push('applied isolation missing selector');
      }
      if (record.status === 'ACTIVE' && record.verification?.selectedPodUids?.length !== 1) {
        errors.push('ACTIVE isolation lacks exactly-one-pod verification');
      }
    }
  }
  return { valid: errors.length === 0, errors };
}

/**
 * Pick a label selector from the pod's REAL labels that selects
 * exactly this pod among `pods` (same namespace list). Tries single
 * labels (identity-ish keys first), then pairs, then all labels.
 * Returns the selector object or null when even all labels are
 * shared (ambiguous — caller must refuse, AB-1).
 */
export function pickUniquePodSelector(pod, pods) {
  const labels = { ...(pod?.metadata?.labels || {}) };
  delete labels['pod-template-generation'];
  const keys = Object.keys(labels);
  if (keys.length === 0) return null;
  const uid = pod.metadata.uid;
  const matches = (selector) => pods.filter((candidate) =>
    Object.entries(selector).every(([k, v]) => candidate.metadata?.labels?.[k] === v));
  const isExact = (selector) => {
    const found = matches(selector);
    return found.length === 1 && found[0].metadata?.uid === uid;
  };
  const preferred = [
    'app.kubernetes.io/instance', 'app.kubernetes.io/name', 'app', 'name',
    'app.kubernetes.io/component', 'component', 'pod-template-hash',
    'controller-revision-hash', 'statefulset.kubernetes.io/pod-name'
  ];
  const ordered = [...preferred.filter((k) => keys.includes(k)), ...keys.filter((k) => !preferred.includes(k))];
  for (const key of ordered) {
    const selector = { [key]: labels[key] };
    if (isExact(selector)) return selector;
  }
  for (let i = 0; i < ordered.length; i++) {
    for (let j = i + 1; j < ordered.length; j++) {
      const selector = { [ordered[i]]: labels[ordered[i]], [ordered[j]]: labels[ordered[j]] };
      if (isExact(selector)) return selector;
    }
  }
  return isExact(labels) ? labels : null;
}

function labelSelectorString(selector) {
  return Object.entries(selector).map(([k, v]) => `${k}=${v}`).join(',');
}

/**
 * Generate Kubernetes NetworkPolicy manifest to completely air-gap a pod.
 * Labels are REQUIRED (AB-1): the old default guessed a selector from
 * the pod name, which typically selects zero pods (or a whole
 * workload). Callers must pass the pod's real, verified labels.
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
  const matchLabels = options.labels || options.podLabels || options.selector;
  if (!matchLabels || typeof matchLabels !== 'object' || Object.keys(matchLabels).length === 0) {
    throw new Error(
      'generateQuarantineNetworkPolicy: explicit pod labels are required — ' +
      'refusing to guess a selector from the pod name (it may select zero or many pods).'
    );
  }
  const manifest = {
    apiVersion: 'networking.k8s.io/v1',
    kind: 'NetworkPolicy',
    metadata: {
      name: quarantinePolicyName(podName),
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
      podSelector: { matchLabels },
      policyTypes: ['Ingress', 'Egress'],
      ingress: [],
      egress: []
    }
  };
  return yamlDump(manifest);
}

async function kubectlJson(ctxArgs, kubeEnv, args) {
  const { stdout } = await execa('kubectl', [...ctxArgs, ...args], {
    env: kubeEnv,
    timeout: KUBECTL_TIMEOUT_MS
  });
  return JSON.parse(stdout);
}

/**
 * Isolate a Kubernetes pod by applying a strict air-gap NetworkPolicy.
 * Requires clusterName + provider (options or object arg). ACTIVE is
 * stamped only after post-apply verification that the policy selects
 * exactly the target pod UID on the recorded cluster; every failure
 * path leaves an honest STAGED (nothing applied) or UNVERIFIED
 * (applied but not verified — release can still delete it) record.
 */
export async function isolatePod(arg1, arg2 = 'default', arg3 = {}) {
  await ensureVigilanteConfig();
  const containmentsDir = getVigilanteContainmentsDir();
  let podName;
  let namespace = 'default';
  let options = {};
  if (typeof arg1 === 'object' && arg1 !== null) {
    podName = arg1.podName || arg1.name;
    namespace = arg1.namespace || 'default';
    options = arg1;
  } else {
    podName = arg1;
    namespace = typeof arg2 === 'string' ? arg2 : 'default';
    options = typeof arg3 === 'object' && arg3 !== null ? arg3 : {};
  }
  if (!podName || !POD_NAME_RE.test(String(podName))) {
    throw new Error(`isolatePod: invalid pod name '${podName}'`);
  }
  if (!isValidDnsLabel(namespace)) {
    throw new Error(`isolatePod: invalid namespace '${namespace}'`);
  }
  const clusterName = options.clusterName || null;
  const provider = options.provider || null;
  if (!clusterName || !provider) {
    throw new Error(
      'isolatePod: clusterName and provider are required — refusing ambient-context containment. ' +
      'Callers must name the cluster the pod lives on.'
    );
  }

  const containmentId = newContainmentId('cont');
  const record = {
    schemaVersion: 2,
    id: containmentId,
    containmentId,
    type: 'NETWORK_ISOLATION',
    target: podName,
    namespace,
    clusterName,
    provider,
    context: null,
    podUid: null,
    selector: null,
    policyName: quarantinePolicyName(podName),
    policyYaml: null,
    active: false,
    status: 'STAGED',
    stagedAt: new Date().toISOString(),
    isolatedAt: null,
    reason: options.reason || 'Active Threat Containment',
    appliedToCluster: false,
    executed: false,
    cniEnforcement: 'unverified',
    evidenceSigning: { attempted: false, signed: false, error: null }
  };

  if (options.apply !== false) {
    const kubeEnv = options.kubeEnv || getKubeExecutionEnv();
    try {
      const { ctxArgs, context } = options.ctxArgs
        ? { ctxArgs: validateCtxArgs(options.ctxArgs), context: validateCtxArgs(options.ctxArgs)[1] }
        : await resolveClusterContext(clusterName, provider, kubeEnv);
      record.context = context;

      const pod = await kubectlJson(ctxArgs, kubeEnv, [
        'get', 'pod', podName, '-n', namespace, '--request-timeout=5s', '-o', 'json'
      ]);
      if (pod.metadata?.name !== podName || pod.metadata?.namespace !== namespace || !pod.metadata?.uid) {
        throw new Error(`Pod lookup returned unexpected identity for ${namespace}/${podName}`);
      }
      record.podUid = pod.metadata.uid;
      if (pod.spec?.hostNetwork) {
        throw new Error('Target pod uses hostNetwork: NetworkPolicy cannot isolate it — refusing to claim containment.');
      }
      const podList = await kubectlJson(ctxArgs, kubeEnv, [
        'get', 'pods', '-n', namespace, '--request-timeout=5s', '-o', 'json'
      ]);
      const pods = podList.items || [];
      let selector;
      const callerLabels = options.labels || options.podLabels || options.selector;
      if (callerLabels) {
        const labels = pod.metadata.labels || {};
        const mismatched = Object.entries(callerLabels).filter(([k, v]) => labels[k] !== v);
        if (mismatched.length > 0) {
          throw new Error(`Caller-supplied labels do not match the pod's real labels: ${mismatched.map(([k]) => k).join(', ')}`);
        }
        const selected = pods.filter((candidate) =>
          Object.entries(callerLabels).every(([k, v]) => candidate.metadata?.labels?.[k] === v));
        if (selected.length !== 1 || selected[0].metadata?.uid !== record.podUid) {
          throw new Error(`Caller-supplied selector selects ${selected.length} pod(s), not exactly the target — refusing ambiguous isolation.`);
        }
        selector = { ...callerLabels };
      } else {
        selector = pickUniquePodSelector(pod, pods);
        if (!selector) {
          throw new Error(
            'No label selector uniquely identifies the target pod (labels are shared with other pods) — ' +
            'refusing ambiguous isolation that would air-gap other workloads.'
          );
        }
      }
      record.selector = selector;
      record.policyYaml = generateQuarantineNetworkPolicy(podName, namespace, { ...options, labels: selector });

      await execa('kubectl', [...ctxArgs, 'apply', '-f', '-'], {
        input: record.policyYaml,
        env: kubeEnv,
        timeout: KUBECTL_TIMEOUT_MS
      });
      record.appliedToCluster = true;
      record.executed = true;

      // Verify (AB-1): policy exists with our selector and selects
      // exactly the target UID; pod identity unchanged.
      const policy = await kubectlJson(ctxArgs, kubeEnv, [
        'get', 'networkpolicy', record.policyName, '-n', namespace, '--request-timeout=5s', '-o', 'json'
      ]);
      const appliedSelector = policy.spec?.podSelector?.matchLabels || {};
      const selectorMatches = Object.keys(appliedSelector).length === Object.keys(selector).length &&
        Object.entries(selector).every(([k, v]) => appliedSelector[k] === v);
      const selected = await kubectlJson(ctxArgs, kubeEnv, [
        'get', 'pods', '-n', namespace, '-l', labelSelectorString(selector),
        '--request-timeout=5s', '-o', 'json'
      ]);
      const selectedUids = (selected.items || []).map((item) => item.metadata?.uid);
      if (!selectorMatches || selectedUids.length !== 1 || selectedUids[0] !== record.podUid) {
        record.status = 'UNVERIFIED';
        record.verification = { selectedPodUids: selectedUids, selectorMatches, verifiedAt: new Date().toISOString() };
        record.applyError =
          `Post-apply verification failed: policy selects ${selectedUids.length} pod(s)` +
          `${selectorMatches ? '' : ' with a different selector'} — NOT claiming ACTIVE. ` +
          'Release this containment to remove the policy.';
        logger.warn('SOAR', record.applyError);
      } else {
        record.verification = { selectedPodUids: selectedUids, selectorMatches: true, verifiedAt: new Date().toISOString() };
        record.active = true;
        record.status = 'ACTIVE';
        record.isolatedAt = new Date().toISOString();
        logger.info('SOAR', `Verified isolation NetworkPolicy ${record.policyName} selects exactly ${namespace}/${podName} (${record.podUid}) on ${context}`);
      }
    } catch (err) {
      if (!record.appliedToCluster) {
        record.status = 'STAGED';
        record.active = false;
      }
      record.applyError = err.message;
      logger.warn('SOAR', `Isolation not ACTIVE (staged/unverified): ${err.message}`);
    }
  } else {
    record.note = 'apply:false — staged only; no pod lookup or policy application was performed, the pod is NOT isolated.';
  }

  const recordFile = path.join(containmentsDir, `${containmentId}.json`);
  await writeContainmentRecord(recordFile, record);

  // Evidence signing outcome is recorded, never warn-only (AB-3).
  record.evidenceSigning.attempted = true;
  try {
    await saveEvidenceFile('containments', namespace, `${containmentId}.json`, JSON.stringify(record, null, 2));
    const signResult = await autoSignIfConfigured(path.join(getHostEvidenceDir('containments', namespace), `${containmentId}.json`));
    // Only an explicit true counts as signed; an undefined return
    // (signing not configured) is recorded as unknown, not success.
    record.evidenceSigning.signed = signResult === true;
    record.evidenceSigning.outcome = signResult === true ? 'signed'
      : signResult === false ? 'not-signed' : 'unknown (signer returned no outcome)';
    if (signResult !== true) record.evidenceSigning.error = `evidence not confirmed signed: ${record.evidenceSigning.outcome}`;
  } catch (evErr) {
    record.evidenceSigning.signed = false;
    record.evidenceSigning.error = evErr.message;
    logger.warn('SOAR', `Failed to sign containment evidence: ${evErr.message}`);
  }
  await writeContainmentRecord(recordFile, record);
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

  const containmentId = newContainmentId('cont-freeze');
  const record = {
    schemaVersion: 2,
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
  await writeContainmentRecord(recordFile, record);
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

  const containmentId = newContainmentId('cont-ip');
  const record = {
    schemaVersion: 2,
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
  await writeContainmentRecord(recordFile, record);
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

  const containmentId = newContainmentId('cont-acct');
  const record = {
    schemaVersion: 2,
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
  await writeContainmentRecord(recordFile, record);
  return record;
}


/**
 * List containment records. RELEASED records are excluded (AB-3);
 * corrupt/invalid records are surfaced as CORRUPT entries instead of
 * silently dropped; legacy ACTIVE records without the AB-1 binding
 * are shown inactive/unverified, never active.
 */
export async function listActiveContainments() {
  await ensureVigilanteConfig();
  const containmentsDir = getVigilanteContainmentsDir();
  let files;
  try {
    files = await fs.readdir(containmentsDir);
  } catch (err) {
    logger.warn('SOAR', `Failed to list containments: ${err.message}`);
    return [];
  }
  const records = [];
  for (const f of files) {
    if (!f.endsWith('.json')) continue;
    const stem = f.slice(0, -'.json'.length);
    try {
      const parsed = JSON.parse(await fs.readFile(path.join(containmentsDir, f), 'utf8'));
      if (parsed.status === 'RELEASED') continue;
      const { valid, errors } = validateContainmentRecord(parsed, stem);
      if (!valid) {
        records.push({
          id: stem,
          containmentId: stem,
          type: parsed.type || 'UNKNOWN',
          status: 'CORRUPT',
          active: false,
          appliedToCluster: false,
          corrupt: true,
          errors,
          target: parsed.target || null,
          namespace: parsed.namespace || null
        });
        continue;
      }
      parsed.active = parsed.status === 'ACTIVE' && parsed.appliedToCluster === true &&
        parsed.verification?.selectedPodUids?.length === 1;
      records.push(parsed);
    } catch (err) {
      records.push({
        id: stem,
        containmentId: stem,
        type: 'UNKNOWN',
        status: 'CORRUPT',
        active: false,
        appliedToCluster: false,
        corrupt: true,
        errors: [`unparseable record: ${err.message}`],
        target: null,
        namespace: null
      });
    }
  }
  return records.sort((a, b) => new Date(b.isolatedAt || b.blockedAt || b.stagedAt || 0) - new Date(a.isolatedAt || a.blockedAt || a.stagedAt || 0));
}

/**
 * Release a containment. For an applied isolation the delete runs
 * ONLY against the recorded cluster/context (AB-2), without
 * --ignore-not-found false success: NotFound is accepted only after
 * verifying absence on that same cluster, and a successful delete is
 * verified absent before RELEASED is stamped.
 */
export async function releaseContainment(containmentId, options = {}) {
  await ensureVigilanteConfig();
  const containmentsDir = getVigilanteContainmentsDir();
  const recordFile = resolvePathInside(containmentsDir, `${containmentId}.json`);
  if (!fsSync.existsSync(recordFile)) {
    throw new Error(`Containment record '${containmentId}' not found.`);
  }
  let record;
  try {
    record = JSON.parse(await fs.readFile(recordFile, 'utf8'));
  } catch (err) {
    throw new Error(`Containment record '${containmentId}' is corrupt and cannot be released safely: ${err.message}`);
  }
  const fail = async (message) => {
    record.releaseError = message;
    record.releaseAttemptedAt = new Date().toISOString();
    await writeContainmentRecord(recordFile, record);
    return { success: false, error: message, record };
  };
  const { valid, errors } = validateContainmentRecord(record, containmentId);
  const wasApplied = record.appliedToCluster === true || record.status === 'ACTIVE' || record.status === 'UNVERIFIED';
  if (!valid && wasApplied) {
    return fail(`Refusing release: record failed schema validation (${errors.join('; ')}). Manual review required before any cluster delete.`);
  }
  if (record.status === 'RELEASED') {
    return { success: true, record, alreadyReleased: true };
  }

  if (wasApplied && record.type === 'NETWORK_ISOLATION') {
    if (!record.clusterName || !record.provider || !record.policyName || !record.namespace) {
      return fail('Containment was applied but cluster/provider/policy coordinates are not recorded; release cannot be verified against the right cluster.');
    }
    const kubeEnv = options.kubeEnv || getKubeExecutionEnv();
    let ctxArgs;
    let context;
    try {
      ({ ctxArgs, context } = await resolveClusterContext(record.clusterName, record.provider, kubeEnv));
    } catch (err) {
      return fail(`Cannot resolve recorded cluster '${record.clusterName}' (${record.provider}): ${err.message}`);
    }
    if (record.context && context !== record.context) {
      return fail(`Recorded context '${record.context}' no longer resolves for cluster '${record.clusterName}' (now '${context}'); refusing to delete on a different context.`);
    }
    const verifyAbsent = async () => {
      try {
        await execa('kubectl', [...ctxArgs, 'get', 'networkpolicy', record.policyName, '-n', record.namespace, '--request-timeout=5s'], {
          env: kubeEnv, timeout: KUBECTL_TIMEOUT_MS
        });
        return false;
      } catch (err) {
        return /notfound|not found/i.test(`${err.stderr || ''} ${err.message || ''}`);
      }
    };
    try {
      await execa('kubectl', [...ctxArgs, 'delete', 'networkpolicy', record.policyName, '-n', record.namespace], {
        env: kubeEnv, timeout: KUBECTL_TIMEOUT_MS
      });
    } catch (err) {
      if (!/notfound|not found/i.test(`${err.stderr || ''} ${err.message || ''}`)) {
        return fail(`Failed to delete NetworkPolicy ${record.policyName} on ${context}: ${err.message}`);
      }
      record.releaseNote = 'Policy already absent on the recorded cluster (verified).';
    }
    if (!(await verifyAbsent())) {
      return fail(`NetworkPolicy ${record.policyName} still present on ${context} after delete; containment NOT released.`);
    }
    logger.info('SOAR', `Removed isolation NetworkPolicy ${record.policyName} on ${context} (verified absent)`);
  } else if (wasApplied) {
    return fail('Record claims appliedToCluster for a non-network containment with no release mechanism; manual review required.');
  }

  record.status = 'RELEASED';
  record.active = false;
  record.appliedToCluster = false;
  delete record.releaseError;
  record.releasedAt = new Date().toISOString();
  await writeContainmentRecord(recordFile, record);
  return { success: true, record };
}
