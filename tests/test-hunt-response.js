import assert from 'node:assert';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

console.log('🧪 Testing hunt response phase: manifest validation, state verification, attestation honesty...');

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vigilante-hunt-response-'));
process.env.XDG_CONFIG_HOME = path.join(tmpRoot, 'xdg');
delete process.env.VIGILANTE_HUNTS_DIR;
delete process.env.VIGILANTE_HUNT_SEED;
delete process.env.VIGILANTE_HUNT_RESPONSE_STATE;
for (const v of ['http_proxy', 'https_proxy', 'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'all_proxy']) {
  delete process.env[v];
}

const {
  HUNT_RESPONSE_POINTS,
  huntResponseChallengeId,
  loadHuntManifest,
  publicHuntMetadata,
  validateHuntManifest
} = await import('../src/engine/hunt.js');
const {
  verifyResponseAction,
  getHuntResponseStatus,
  loadOperatorAttestations
} = await import('../src/engine/hunt-response.js');

let passed = 0;
function ok(name) {
  passed += 1;
  console.log(`  ✔ ${name}`);
}

// Isolated state surfaces per test: a containments dir and an attestation
// file path that start absent (UNKNOWN territory) unless a test creates them.
let surfaceSeq = 0;
function freshContext(extra = {}) {
  surfaceSeq += 1;
  const dir = path.join(tmpRoot, `surface-${surfaceSeq}`);
  fs.mkdirSync(dir, { recursive: true });
  return {
    seed: null,
    containmentsDir: path.join(dir, 'containments'),
    attestationFile: path.join(dir, 'response-state.json'),
    ...extra
  };
}

function writeRecord(context, record) {
  fs.mkdirSync(context.containmentsDir, { recursive: true });
  const id = record.containmentId || record.id;
  fs.writeFileSync(path.join(context.containmentsDir, `${id}.json`), JSON.stringify(record, null, 2));
}

function writeAttestations(context, attestations, mode = 0o600) {
  fs.writeFileSync(context.attestationFile, JSON.stringify({ version: 1, attestations }), { mode });
  fs.chmodSync(context.attestationFile, mode);
}

// --- 1. Shipped manifests declare response phases; metadata hides targets
{
  for (const huntId of ['helpful-impostor', 'poisoned-calendar']) {
    const manifest = await loadHuntManifest(huntId, { seed: null });
    assert.strictEqual(manifest.response.actions.length, 3, `${huntId} declares 3 response actions`);
    for (const action of manifest.response.actions) {
      assert.strictEqual(action.points, HUNT_RESPONSE_POINTS);
      assert.ok(action.target, 'seeded manifest carries the server-side target');
    }
    const pub = publicHuntMetadata(manifest);
    assert.strictEqual(pub.response.actions.length, 3);
    const pubJson = JSON.stringify(pub);
    for (const action of pub.response.actions) {
      assert.ok(!('target' in action), 'public response actions must not carry a target field');
    }
    for (const action of manifest.response.actions) {
      // IP/domain targets are seeded IOCs and must never appear. Literal
      // workload/account names (meetbot, ledgerbot) are named in the
      // public briefing by design, so they are exempt from this check.
      if (action.kind === 'block-ip' || action.kind === 'block-domain') {
        assert.ok(!pubJson.includes(action.target), `public metadata must not leak target of ${action.id}`);
      }
    }
    assert.strictEqual(
      pub.response.actions[0].challengeId,
      huntResponseChallengeId(huntId, pub.response.actions[0].id)
    );
  }
  ok('shipped hunts declare 3 response actions; public metadata carries no targets');
}

// --- 2. Manifest validation fails closed
{
  const base = JSON.parse(JSON.stringify(await loadHuntManifest('helpful-impostor', { seed: null })));
  // loadHuntManifest strips seedTokens; restore a raw-shaped manifest for
  // validation tests by re-declaring the tokens the targets reference.
  base.seedTokens = [
    { token: '{{IMPOSTOR_IP}}', kind: 'ip', canonical: '10.20.30.147', range: [100, 250] },
    { token: '{{EXFIL_DOMAIN}}', kind: 'domain', canonical: 'payroll-sync.example' }
  ];
  base.response.actions[1].target = '{{IMPOSTOR_IP}}';
  base.response.actions[2].target = '{{EXFIL_DOMAIN}}';
  validateHuntManifest(JSON.parse(JSON.stringify(base)));

  const mutations = [
    ['unknown kind', m => { m.response.actions[0].kind = 'nuke-it'; }],
    ['duplicate action id', m => { m.response.actions[1].id = m.response.actions[0].id; }],
    ['action id collides with finding', m => { m.response.actions[0].id = m.findings[0].id; }],
    ['placeholder in action title', m => { m.response.actions[0].title = 'Block {{IMPOSTOR_IP}}'; }],
    ['undeclared target token', m => { m.response.actions[1].target = '{{NOPE}}'; }],
    ['kind/token mismatch', m => { m.response.actions[1].target = '{{EXFIL_DOMAIN}}'; }],
    ['literal block-ip target not an IP', m => { m.response.actions[1].target = 'evil.example'; }],
    ['literal block-domain target not a domain', m => { m.response.actions[2].target = 'not a domain'; }],
    ['points out of bounds', m => { m.response.actions[0].points = 0; }],
    ['empty actions', m => { m.response.actions = []; }],
    ['missing target', m => { delete m.response.actions[0].target; }]
  ];
  for (const [name, mutate] of mutations) {
    const candidate = JSON.parse(JSON.stringify(base));
    mutate(candidate);
    assert.throws(() => validateHuntManifest(candidate), /Invalid hunt manifest/, name);
  }
  ok('response manifest validation fails closed (11 malformed shapes)');
}

// --- 3. UNKNOWN when nothing is configured to check — never scored
{
  const context = freshContext();
  const verdict = await verifyResponseAction({
    huntId: 'helpful-impostor', actionId: 'block-impostor-source', teamId: 'team-1', context
  });
  assert.strictEqual(verdict.outcome, 'UNKNOWN');
  assert.strictEqual(verdict.basis, null);
  const status = await getHuntResponseStatus({ huntId: 'helpful-impostor', teamId: 'team-1', context });
  assert.ok(status.actions.every(a => a.outcome === 'UNKNOWN'));
  ok('unconfigured verification is UNKNOWN, not a fabricated pass');
}

// --- 4. Operator attestation: ATTESTED is labelled, never VERIFIED
{
  const context = freshContext();
  writeAttestations(context, [
    { huntId: 'helpful-impostor', actionId: 'revoke-legacy-key', teamId: null, state: 'done', attestedBy: 'op-alice' },
    { huntId: 'helpful-impostor', actionId: 'block-impostor-source', teamId: 'team-1', state: 'done', attestedBy: 'op-alice' },
    { huntId: 'helpful-impostor', actionId: 'block-exfil-domain', teamId: null, state: 'not-done', attestedBy: 'op-alice' }
  ]);
  const blanket = await verifyResponseAction({ huntId: 'helpful-impostor', actionId: 'revoke-legacy-key', teamId: 'team-9', context });
  assert.strictEqual(blanket.outcome, 'ATTESTED');
  assert.notStrictEqual(blanket.outcome, 'VERIFIED');
  assert.strictEqual(blanket.basis, 'operator-attested');
  assert.match(blanket.detail, /not independently verified/);

  const specific = await verifyResponseAction({ huntId: 'helpful-impostor', actionId: 'block-impostor-source', teamId: 'team-1', context });
  assert.strictEqual(specific.outcome, 'ATTESTED');
  const otherTeam = await verifyResponseAction({ huntId: 'helpful-impostor', actionId: 'block-impostor-source', teamId: 'team-2', context });
  assert.strictEqual(otherTeam.outcome, 'NOT_DONE', 'team-specific attestation must not cover other teams');

  const notDone = await verifyResponseAction({ huntId: 'helpful-impostor', actionId: 'block-exfil-domain', teamId: 'team-1', context });
  assert.strictEqual(notDone.outcome, 'NOT_DONE');
  assert.strictEqual(notDone.basis, 'operator-attested');
  ok('operator attestation yields labelled ATTESTED / NOT_DONE, team-scoped');
}

// --- 5. Attestation file integrity: corrupt or writable files throw
{
  const corrupt = freshContext();
  fs.writeFileSync(corrupt.attestationFile, '{not json', { mode: 0o600 });
  assert.throws(() => loadOperatorAttestations(corrupt.attestationFile), /not valid JSON/);
  await assert.rejects(
    verifyResponseAction({ huntId: 'helpful-impostor', actionId: 'revoke-legacy-key', context: corrupt }),
    /not valid JSON/
  );

  const writable = freshContext();
  writeAttestations(writable, [], 0o666);
  assert.throws(() => loadOperatorAttestations(writable.attestationFile), /group\/world-writable/);

  const malformed = freshContext();
  writeAttestations(malformed, [{ huntId: 'x', actionId: 'y', state: 'maybe', attestedBy: 'op' }]);
  assert.throws(() => loadOperatorAttestations(malformed.attestationFile), /malformed attestation/);
  ok('corrupt / writable / malformed attestation files fail closed');
}

// --- 6. Containment records: applied proves, staged/released do not
{
  const context = freshContext();
  writeRecord(context, {
    id: 'cont-ip-aaa111', containmentId: 'cont-ip-aaa111', type: 'IP_BLOCK',
    target: '10.20.30.147', status: 'ACTIVE', appliedToCluster: true
  });
  const verified = await verifyResponseAction({ huntId: 'helpful-impostor', actionId: 'block-impostor-source', teamId: 'team-1', context });
  assert.strictEqual(verified.outcome, 'VERIFIED');
  assert.strictEqual(verified.basis, 'containment-record');

  // Records surface in use, no matching record for revoke-key: NOT_DONE.
  const noRecord = await verifyResponseAction({ huntId: 'helpful-impostor', actionId: 'revoke-legacy-key', teamId: 'team-1', context });
  assert.strictEqual(noRecord.outcome, 'NOT_DONE');
  assert.strictEqual(noRecord.basis, 'containment-record');

  // block-domain has no record type: records alone cannot judge it.
  const domain = await verifyResponseAction({ huntId: 'helpful-impostor', actionId: 'block-exfil-domain', teamId: 'team-1', context });
  assert.strictEqual(domain.outcome, 'UNKNOWN');

  const staged = freshContext();
  writeRecord(staged, {
    id: 'cont-ip-bbb222', containmentId: 'cont-ip-bbb222', type: 'IP_BLOCK',
    target: '10.20.30.147', status: 'STAGED', appliedToCluster: false
  });
  const stagedVerdict = await verifyResponseAction({ huntId: 'helpful-impostor', actionId: 'block-impostor-source', context: staged });
  assert.strictEqual(stagedVerdict.outcome, 'NOT_DONE');
  assert.match(stagedVerdict.detail, /STAGED/);

  const released = freshContext();
  writeRecord(released, {
    id: 'cont-ip-ccc333', containmentId: 'cont-ip-ccc333', type: 'IP_BLOCK',
    target: '10.20.30.147', status: 'RELEASED', appliedToCluster: false
  });
  const releasedVerdict = await verifyResponseAction({ huntId: 'helpful-impostor', actionId: 'block-impostor-source', context: released });
  assert.strictEqual(releasedVerdict.outcome, 'NOT_DONE');
  ok('containment records: ACTIVE+applied verifies; STAGED/RELEASED/absent do not');
}

// --- 7. Tampered records are never proof
{
  const context = freshContext();
  // Filename/id mismatch.
  fs.mkdirSync(context.containmentsDir, { recursive: true });
  fs.writeFileSync(
    path.join(context.containmentsDir, 'cont-ip-ddd444.json'),
    JSON.stringify({
      id: 'cont-ip-eee555', containmentId: 'cont-ip-eee555', type: 'IP_BLOCK',
      target: '10.20.30.147', status: 'ACTIVE', appliedToCluster: true
    })
  );
  // Corrupt JSON.
  fs.writeFileSync(path.join(context.containmentsDir, 'cont-ip-fff666.json'), '{broken');
  // ACTIVE isolation missing its binding (tampered/incomplete).
  writeRecord(context, {
    id: 'cont-ggg777', containmentId: 'cont-ggg777', type: 'NETWORK_ISOLATION',
    target: 'meetbot', status: 'ACTIVE', appliedToCluster: true
  });
  const ipVerdict = await verifyResponseAction({ huntId: 'helpful-impostor', actionId: 'block-impostor-source', context });
  assert.strictEqual(ipVerdict.outcome, 'NOT_DONE', 'tampered IP_BLOCK must not verify');
  const isoVerdict = await verifyResponseAction({ huntId: 'poisoned-calendar', actionId: 'isolate-rogue-workload', context });
  assert.strictEqual(isoVerdict.outcome, 'NOT_DONE', 'unbound ACTIVE isolation must not verify');
  ok('tampered/corrupt containment records are ignored, never proof');
}

// --- 8. Valid applied isolation verifies isolate-pod
{
  const context = freshContext();
  writeRecord(context, {
    id: 'cont-hhh888', containmentId: 'cont-hhh888', type: 'NETWORK_ISOLATION',
    target: 'meetbot', status: 'ACTIVE', appliedToCluster: true,
    clusterName: 'vigilante-dev', provider: 'k3d', context: 'k3d-vigilante-dev',
    policyName: 'quarantine-meetbot', namespace: 'default', podUid: 'uid-123',
    selector: { app: 'meetbot' },
    verification: { selectedPodUids: ['uid-123'] }
  });
  const verdict = await verifyResponseAction({ huntId: 'poisoned-calendar', actionId: 'isolate-rogue-workload', teamId: 'team-1', context });
  assert.strictEqual(verdict.outcome, 'VERIFIED');
  assert.strictEqual(verdict.basis, 'containment-record');
  ok('valid ACTIVE isolation record verifies isolate-pod');
}

// --- 9. Seeded targets: verification follows the seed, canonical fails
{
  const seed = 'response-test-seed';
  const seeded = await loadHuntManifest('helpful-impostor', { seed });
  const seededIp = seeded.response.actions.find(a => a.id === 'block-impostor-source').target;
  assert.notStrictEqual(seededIp, '10.20.30.147');

  const canonicalRecord = freshContext({ seed });
  writeRecord(canonicalRecord, {
    id: 'cont-ip-iii999', containmentId: 'cont-ip-iii999', type: 'IP_BLOCK',
    target: '10.20.30.147', status: 'ACTIVE', appliedToCluster: true
  });
  const stale = await verifyResponseAction({ huntId: 'helpful-impostor', actionId: 'block-impostor-source', context: canonicalRecord });
  assert.strictEqual(stale.outcome, 'NOT_DONE', 'blocking the canonical IP must not verify under a seed');

  const seededRecord = freshContext({ seed });
  writeRecord(seededRecord, {
    id: 'cont-ip-jjj000', containmentId: 'cont-ip-jjj000', type: 'IP_BLOCK',
    target: seededIp, status: 'ACTIVE', appliedToCluster: true
  });
  const fresh = await verifyResponseAction({ huntId: 'helpful-impostor', actionId: 'block-impostor-source', context: seededRecord });
  assert.strictEqual(fresh.outcome, 'VERIFIED');
  ok('seeded response targets derive from the seed; canonical state does not verify');
}

// --- 10. Cluster check (injected runner; no cluster in this sandbox)
{
  const cluster = { clusterName: 'vigilante-dev', provider: 'k3d', namespace: 'default' };
  // soar.js binds the policy with a LABEL (live-test finding: reading
  // annotations only made the cluster path never verify).
  const policy = {
    metadata: {
      name: 'quarantine-meetbot',
      labels: {
        'vigilante.containment/quarantine': 'true',
        'vigilante.containment/target-pod': 'meetbot',
        'app.kubernetes.io/managed-by': 'vigilante-soar'
      },
      annotations: { 'vigilante.io/quarantine-reason': 'Active Threat Containment' }
    }
  };
  const present = freshContext({
    cluster,
    kubectlRunner: async () => ({ exitCode: 0, stdout: JSON.stringify(policy), stderr: '' })
  });
  const verified = await verifyResponseAction({ huntId: 'poisoned-calendar', actionId: 'isolate-rogue-workload', context: present });
  assert.strictEqual(verified.outcome, 'VERIFIED');
  assert.strictEqual(verified.basis, 'cluster');

  const absent = freshContext({
    cluster,
    kubectlRunner: async () => ({ exitCode: 1, stdout: '', stderr: 'Error from server (NotFound): networkpolicies.networking.k8s.io "quarantine-meetbot" not found' })
  });
  const notDone = await verifyResponseAction({ huntId: 'poisoned-calendar', actionId: 'isolate-rogue-workload', context: absent });
  assert.strictEqual(notDone.outcome, 'NOT_DONE');
  assert.strictEqual(notDone.basis, 'cluster');

  const unreachable = freshContext({
    cluster,
    kubectlRunner: async () => ({ exitCode: 1, stdout: '', stderr: 'The connection to the server was refused' })
  });
  const unknown = await verifyResponseAction({ huntId: 'poisoned-calendar', actionId: 'isolate-rogue-workload', context: unreachable });
  assert.strictEqual(unknown.outcome, 'UNKNOWN', 'unreachable cluster is UNKNOWN, never NOT_DONE or VERIFIED');

  const unbound = freshContext({
    cluster,
    kubectlRunner: async () => ({
      exitCode: 0,
      stdout: JSON.stringify({ metadata: { name: 'quarantine-meetbot', annotations: {} } }),
      stderr: ''
    })
  });
  const unboundVerdict = await verifyResponseAction({ huntId: 'poisoned-calendar', actionId: 'isolate-rogue-workload', context: unbound });
  assert.strictEqual(unboundVerdict.outcome, 'UNKNOWN', 'unbound policy must not verify');
  ok('cluster isolation check: present verifies, absent NOT_DONE, unreachable/unbound UNKNOWN');
}

// --- 11. No seed/target/answer leakage in verdicts or status
{
  const seed = 'leak-check-seed';
  const context = freshContext({ seed });
  writeAttestations(context, [
    { huntId: 'helpful-impostor', actionId: 'revoke-legacy-key', teamId: null, state: 'done', attestedBy: 'op' }
  ]);
  const seeded = await loadHuntManifest('helpful-impostor', { seed });
  const status = await getHuntResponseStatus({ huntId: 'helpful-impostor', teamId: 'team-1', context });
  const blob = JSON.stringify(status);
  assert.ok(!blob.includes(seed), 'status must not contain the seed');
  for (const action of seeded.response.actions) {
    assert.ok(!blob.includes(action.target), `status must not contain target of ${action.id}`);
  }
  for (const finding of seeded.findings) {
    assert.ok(!blob.includes(finding.answer), `status must not contain answer of ${finding.id}`);
  }
  ok('verdicts/status leak no seed, targets, or answers');
}

// --- 12. Scoring contract (mock): only VERIFIED/ATTESTED may score.
// The real submitHuntResponse lives in tournament.js (parent hunk);
// this mock pins the signature the route codes against.
{
  const calls = [];
  const mockEngine = {
    submitHuntResponse({ teamId, huntId, actionId, verification }) {
      calls.push({ teamId, huntId, actionId, outcome: verification.outcome, basis: verification.basis });
      if (!['VERIFIED', 'ATTESTED'].includes(verification.outcome)) {
        return { success: false, reason: `Response action not verified (${verification.outcome})` };
      }
      return { success: true, points: verification.points };
    }
  };
  for (const outcome of ['VERIFIED', 'ATTESTED', 'NOT_DONE', 'UNKNOWN']) {
    const result = mockEngine.submitHuntResponse({
      teamId: 'team-1', huntId: 'helpful-impostor', actionId: 'revoke-legacy-key',
      verification: { outcome, basis: outcome === 'ATTESTED' ? 'operator-attested' : 'containment-record', points: 150 }
    });
    assert.strictEqual(result.success, ['VERIFIED', 'ATTESTED'].includes(outcome), outcome);
  }
  assert.strictEqual(calls.length, 4);
  ok('scoring contract: VERIFIED/ATTESTED score, NOT_DONE/UNKNOWN never do (mock)');
}

fs.rmSync(tmpRoot, { recursive: true, force: true });
console.log(`✅ test-hunt-response: ${passed} groups passed`);
