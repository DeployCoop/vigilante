import { execa } from 'execa';
import fs from 'node:fs';
import fsPromises from 'node:fs/promises';
import path from 'node:path';
import { logger } from '../utils/logger.js';
import { getVigilanteConfigDir, getVigilanteContainmentsDir } from './config.js';
import { loadHuntManifest } from './hunt.js';
import { quarantinePolicyName, validateContainmentRecord } from './soar.js';
import { getKubeExecutionEnv, resolveClusterContext, KUBECTL_TIMEOUT_MS } from './k8s.js';

/**
 * Hunt response phase: verify that a team actually effected a declared
 * containment action (revoke the key, isolate the pod, block the exfil
 * domain/IP), instead of only naming the IOC in a finding.
 *
 * Verification reads REAL state through existing engine surfaces, in
 * precedence order:
 *   1. SOAR containment records (validateContainmentRecord): an ACTIVE,
 *      applied record matching the action's kind+target proves it.
 *   2. Cluster state (isolate-pod only, when clusterName+provider are
 *      configured): the quarantine NetworkPolicy exists in the cluster.
 *   3. Operator-attested state file, for dataset-only/classroom events
 *      with no cluster: an operator declares response state on disk.
 *
 * Outcomes are honest and never fabricated (Rule 4):
 *   VERIFIED  — real state proves the action was effected.
 *   ATTESTED  — an operator declared it done in the state file.
 *               Attested is NOT verified; the distinction is carried in
 *               every result (`outcome` + `basis`) and must survive to
 *               the API response and any scoring record.
 *   NOT_DONE  — state that could prove it proves it is not in effect
 *               (a STAGED/RELEASED record, an attested not-done, a
 *               missing quarantine policy in a reachable cluster).
 *   UNKNOWN   — nothing configured that could check (no containment
 *               records surface, no cluster, no attestation file).
 *               UNKNOWN is never scored and never upgraded.
 *
 * Targets are seeded IOCs (usually finding answers): they are compared
 * server-side only and never appear in a result object.
 */

export const HUNT_RESPONSE_STATE_FILENAME = 'ctf-hunt-response-state.json';
export const HUNT_RESPONSE_STATE_ENV = 'VIGILANTE_HUNT_RESPONSE_STATE';
export const HUNT_RESPONSE_OUTCOMES = ['VERIFIED', 'ATTESTED', 'NOT_DONE', 'UNKNOWN'];

// Which SOAR record types can prove each action kind, and whether the
// containment-records surface can prove a negative for it. block-domain
// has no record type (SOAR blocks IPs and pods, not DNS names), so the
// records surface can neither prove nor disprove it.
const RECORD_TYPES_BY_KIND = {
  'block-ip': ['IP_BLOCK'],
  'isolate-pod': ['NETWORK_ISOLATION', 'CONTAINER_FREEZE'],
  'revoke-key': ['ACCOUNT_QUARANTINE'],
  'block-domain': []
};

export function getHuntResponseStateFilePath() {
  const override = process.env[HUNT_RESPONSE_STATE_ENV];
  if (override) return path.resolve(override);
  return path.join(getVigilanteConfigDir(), HUNT_RESPONSE_STATE_FILENAME);
}

/**
 * Load the operator-attested response state file, or null when it does
 * not exist (attestation mode off). The file is operator-written only
 * (0600; group/world-writable files are refused — a state file any
 * local user can rewrite would let anyone mint response solves).
 * A corrupt or malformed file throws: silently treating it as absent
 * would flip ATTESTED/NOT_DONE verdicts to UNKNOWN mid-event.
 *
 * Shape:
 * {
 *   "version": 1,
 *   "attestations": [
 *     { "huntId": "helpful-impostor", "actionId": "revoke-legacy-key",
 *       "teamId": null,               // null = applies to every team
 *       "state": "done" | "not-done",
 *       "attestedBy": "operator name", "attestedAt": "ISO-8601",
 *       "note": "optional" }
 *   ]
 * }
 */
export function loadOperatorAttestations(stateFile = getHuntResponseStateFilePath()) {
  let stat;
  try {
    stat = fs.statSync(stateFile);
  } catch (err) {
    if (err && err.code === 'ENOENT') return null;
    throw err;
  }
  if (stat.mode & 0o022) {
    throw new Error(
      `Hunt response state file ${stateFile} is group/world-writable; ` +
      'it must be operator-written only (chmod 600). Refusing to trust it.'
    );
  }
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
  } catch {
    throw new Error(`Hunt response state file ${stateFile} is not valid JSON; fix or remove it (refusing to guess response state)`);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) ||
      parsed.version !== 1 || !Array.isArray(parsed.attestations)) {
    throw new Error(`Hunt response state file ${stateFile} must be { version: 1, attestations: [...] }`);
  }
  for (const entry of parsed.attestations) {
    const ok = entry && typeof entry === 'object' &&
      typeof entry.huntId === 'string' && entry.huntId &&
      typeof entry.actionId === 'string' && entry.actionId &&
      (entry.teamId === null || entry.teamId === undefined ||
        (typeof entry.teamId === 'string' && entry.teamId)) &&
      ['done', 'not-done'].includes(entry.state) &&
      typeof entry.attestedBy === 'string' && entry.attestedBy.trim();
    if (!ok) {
      throw new Error(`Hunt response state file ${stateFile} has a malformed attestation entry (huntId, actionId, state done|not-done, attestedBy required)`);
    }
  }
  return parsed.attestations;
}

function findAttestation(attestations, { huntId, actionId, teamId }) {
  // A team-specific attestation wins over a blanket (teamId: null) one;
  // within the same specificity the last entry wins, so an operator can
  // correct state by appending.
  let blanket = null;
  let specific = null;
  for (const entry of attestations) {
    if (entry.huntId !== huntId || entry.actionId !== actionId) continue;
    if (entry.teamId === null || entry.teamId === undefined) blanket = entry;
    else if (teamId && entry.teamId === teamId) specific = entry;
  }
  return specific || blanket;
}

/**
 * Read every containment record in a directory. Returns null when the
 * directory does not exist (SOAR surface not in use — nothing can be
 * proved either way), else { records, invalidCount }. Records that
 * fail schema validation (tampered, corrupt, id mismatch with the
 * filename) are counted and ignored: they are never proof.
 */
async function readContainmentRecords(containmentsDir) {
  let entries;
  try {
    entries = await fsPromises.readdir(containmentsDir);
  } catch (err) {
    if (err && err.code === 'ENOENT') return null;
    throw err;
  }
  const records = [];
  let invalidCount = 0;
  for (const name of entries) {
    if (!name.endsWith('.json')) continue;
    let parsed;
    try {
      parsed = JSON.parse(await fsPromises.readFile(path.join(containmentsDir, name), 'utf8'));
    } catch {
      invalidCount += 1;
      continue;
    }
    const { valid } = validateContainmentRecord(parsed, name.slice(0, -'.json'.length));
    if (!valid) {
      invalidCount += 1;
      continue;
    }
    records.push(parsed);
  }
  return { records, invalidCount };
}

function checkContainmentRecords(action, surface) {
  const types = RECORD_TYPES_BY_KIND[action.kind] || [];
  if (types.length === 0 || surface === null) return null;
  // An existing-but-empty records dir is not a surface in use; treating
  // it as one masks more specific cluster/attestation verdicts.
  if (surface.records.length === 0 && surface.invalidCount === 0) return null;
  const matching = surface.records.filter(
    r => types.includes(r.type) && r.target === action.target
  );
  const applied = matching.find(r => r.status === 'ACTIVE' && r.appliedToCluster === true);
  if (applied) {
    return {
      outcome: 'VERIFIED',
      basis: 'containment-record',
      detail: `SOAR containment ${applied.containmentId || applied.id} (${applied.type}) is ACTIVE and applied`
    };
  }
  if (matching.length > 0) {
    const statuses = [...new Set(matching.map(r => r.status))].join(', ');
    return {
      outcome: 'NOT_DONE',
      basis: 'containment-record',
      detail: `Matching SOAR containment exists but is not in effect (status: ${statuses})`
    };
  }
  // The records surface is in use and this kind is record-checkable:
  // no matching record means the action was not effected through SOAR.
  return {
    outcome: 'NOT_DONE',
    basis: 'containment-record',
    detail: 'No SOAR containment record matches this action'
  };
}

async function checkClusterIsolation(action, cluster, kubectlRunner) {
  const namespace = cluster.namespace || 'default';
  const policyName = quarantinePolicyName(action.target);
  const run = kubectlRunner || (async (args) => {
    const kubeEnv = getKubeExecutionEnv();
    const { ctxArgs } = await resolveClusterContext(cluster.clusterName, cluster.provider, kubeEnv);
    return execa('kubectl', [...ctxArgs, ...args], {
      env: kubeEnv,
      timeout: KUBECTL_TIMEOUT_MS,
      reject: false
    });
  });
  let result;
  try {
    result = await run(['get', 'networkpolicy', policyName, '-n', namespace, '-o', 'json']);
  } catch (err) {
    return {
      outcome: 'UNKNOWN',
      basis: null,
      detail: `Cluster check could not run: ${err.message}`
    };
  }
  if (result.exitCode !== 0) {
    if (/notfound/i.test(result.stderr || '')) {
      return {
        outcome: 'NOT_DONE',
        basis: 'cluster',
        detail: `No quarantine NetworkPolicy for this workload in namespace '${namespace}'`
      };
    }
    return {
      outcome: 'UNKNOWN',
      basis: null,
      detail: 'Cluster check failed; isolation state cannot be determined'
    };
  }
  let policy;
  try {
    policy = JSON.parse(result.stdout);
  } catch {
    return { outcome: 'UNKNOWN', basis: null, detail: 'Cluster returned an unparseable NetworkPolicy' };
  }
  // soar.js binds the policy with a label; accept the annotation too so
  // operator-applied policies can bind the same way.
  const boundTarget = policy?.metadata?.labels?.['vigilante.containment/target-pod']
    ?? policy?.metadata?.annotations?.['vigilante.containment/target-pod'];
  if (boundTarget !== action.target) {
    return {
      outcome: 'UNKNOWN',
      basis: null,
      detail: 'A quarantine-named NetworkPolicy exists but is not bound to this workload; refusing to claim isolation'
    };
  }
  return {
    outcome: 'VERIFIED',
    basis: 'cluster',
    detail: `Quarantine NetworkPolicy ${policyName} is present in namespace '${namespace}'`
  };
}

/**
 * Verify one response action for one team against real state.
 *
 * context: {
 *   huntsDir?, seed?,                 // manifest loading (seeded target)
 *   containmentsDir?,                 // default getVigilanteContainmentsDir()
 *   attestationFile?,                 // default getHuntResponseStateFilePath()
 *   cluster?: { clusterName, provider, namespace? },  // isolate-pod live check
 *   kubectlRunner?                    // injectable for tests
 * }
 *
 * Throws on unknown hunt/action and on a corrupt attestation file
 * (fail closed). State outcomes are returned, never thrown:
 * { huntId, actionId, teamId, kind, points, outcome, basis, detail,
 *   checkedAt } — basis is 'containment-record' | 'cluster' |
 * 'operator-attested' | null. The seeded target never appears.
 *
 * @param {{ huntId: string, actionId: string, teamId?: string|null,
 *           context?: object }} args
 */
export async function verifyResponseAction({ huntId, actionId, teamId = null, context = {} } = {}) {
  const manifest = await loadHuntManifest(huntId, {
    huntsDir: context.huntsDir,
    seed: context.seed
  });
  const action = (manifest.response?.actions || []).find(a => a.id === actionId);
  if (!action) {
    throw new Error(`Hunt '${huntId}' has no response action '${actionId}'`);
  }
  const base = {
    huntId,
    actionId,
    teamId: teamId || null,
    kind: action.kind,
    points: action.points,
    checkedAt: new Date().toISOString()
  };

  // 1. Real containment state. An applied record is proof and wins over
  //    any attestation; a records-surface NOT_DONE is held, not final,
  //    because an operator attestation may cover action effected
  //    outside SOAR (e.g. revoked in the IdP console).
  const surface = await readContainmentRecords(
    context.containmentsDir || getVigilanteContainmentsDir()
  );
  const recordVerdict = checkContainmentRecords(action, surface);
  if (recordVerdict?.outcome === 'VERIFIED') {
    return { ...base, ...recordVerdict };
  }

  // 2. Live cluster state for isolate-pod, when configured. VERIFIED
  //    wins; NOT_DONE/UNKNOWN fall through to attestation.
  let clusterVerdict = null;
  if (action.kind === 'isolate-pod' && context.cluster?.clusterName && context.cluster?.provider) {
    clusterVerdict = await checkClusterIsolation(action, context.cluster, context.kubectlRunner);
    if (clusterVerdict.outcome === 'VERIFIED') {
      return { ...base, ...clusterVerdict };
    }
  }

  // 3. Operator attestation (dataset-only events). Labelled ATTESTED,
  //    never VERIFIED.
  const attestations = loadOperatorAttestations(
    context.attestationFile || getHuntResponseStateFilePath()
  );
  if (attestations !== null) {
    const entry = findAttestation(attestations, { huntId, actionId, teamId });
    if (entry) {
      return {
        ...base,
        outcome: entry.state === 'done' ? 'ATTESTED' : 'NOT_DONE',
        basis: 'operator-attested',
        detail: entry.state === 'done'
          ? `Operator-attested done by ${entry.attestedBy} (not independently verified)`
          : `Operator-attested not done by ${entry.attestedBy}`
      };
    }
    // Attestation mode is on and the operator has not declared this
    // action done for this team: that is a not-done, unless real state
    // already gave a more specific reason.
    if (!recordVerdict && !clusterVerdict) {
      return {
        ...base,
        outcome: 'NOT_DONE',
        basis: 'operator-attested',
        detail: 'Operator response state file declares no completion for this action'
      };
    }
  }

  if (recordVerdict) return { ...base, ...recordVerdict };
  if (clusterVerdict) return { ...base, ...clusterVerdict };
  return {
    ...base,
    outcome: 'UNKNOWN',
    basis: null,
    detail: 'No containment records, cluster, or operator attestation configured to check this action'
  };
}

/**
 * Response-phase status for one hunt (and optionally one team): every
 * declared action with its current verification outcome. Targets,
 * answers, and the seed never appear. A hunt without a response phase
 * returns { huntId, actions: [] }.
 *
 * @param {{ huntId: string, teamId?: string|null, context?: object }} args
 */
export async function getHuntResponseStatus({ huntId, teamId = null, context = {} } = {}) {
  const manifest = await loadHuntManifest(huntId, {
    huntsDir: context.huntsDir,
    seed: context.seed
  });
  const actions = [];
  for (const action of manifest.response?.actions || []) {
    const verdict = await verifyResponseAction({ huntId, actionId: action.id, teamId, context });
    actions.push({
      id: action.id,
      title: action.title,
      kind: action.kind,
      points: action.points,
      outcome: verdict.outcome,
      basis: verdict.basis,
      detail: verdict.detail
    });
  }
  logger.debug?.('HUNT:RESPONSE', `Status for hunt '${huntId}': ${actions.map(a => `${a.id}=${a.outcome}`).join(', ') || 'no response phase'}`);
  return { huntId, teamId: teamId || null, actions };
}
