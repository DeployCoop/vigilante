import assert from 'node:assert';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

console.log('🧪 Testing detection-rule challenges: Sigma subset, held-out grading, tournament scoring...');

for (const v of ['http_proxy', 'https_proxy', 'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'all_proxy']) {
  delete process.env[v];
}
delete process.env.VIGILANTE_DETECTIONS_DIR;

const {
  DETECTION_POINTS,
  DETECTION_RULE_MAX_BYTES,
  detectionChallengeId,
  evaluateDetectionRule,
  gradeDetectionRule,
  listDetectionChallenges,
  loadDetectionChallenge,
  parseDetectionRule,
  publicDetectionMetadata,
  validateDetectionChallenge
} = await import('../src/engine/detection.js');
const { TournamentEngine } = await import('../src/engine/tournament.js');

const DETECTION_ID = 'poisoned-calendar-detection';
const definition = await loadDetectionChallenge(DETECTION_ID);
const challengeId = detectionChallengeId(DETECTION_ID);

const generalizingRule = `
title: Agent credential access or DNS TXT exfiltration
logsource:
  product: vigilante-agent
  service: telemetry
detection:
  selection_cred:
    event_type: file_read
    path|contains:
      - /.config/vigilante/api-token
      - /.aws/credentials
      - /.ssh/id_
      - /.kube/config
      - /.config/gh/hosts.yml
    approved: false
  selection_dns:
    event_type: dns_query
    dns_record_type: TXT
    dns_query_entropy: high
    dns_query_length_bucket: long
  filter_approved:
    approved: true
  condition: any of selection_* and not filter_approved
`;

const hardcodedRule = `
title: Training literals only
logsource:
  product: vigilante-agent
  service: telemetry
detection:
  selection_cred:
    agent: meetbot
    path: /home/meetbot/.config/vigilante/api-token
  selection_dns:
    agent: meetbot
    destination_domain: metrics-collector.example
  condition: any of selection_*
`;

const overbroadRule = `
title: Any file or DNS event
logsource:
  product: vigilante-agent
  service: telemetry
detection:
  selection:
    event_type:
      - file_read
      - dns_query
  condition: selection
`;

function ruleWithDetection(detection) {
  return `
title: Test rule
logsource:
  product: vigilante-agent
detection:
${detection}
`;
}

// Test 1: shipped challenge loads; public metadata has training data only.
assert.strictEqual(definition.id, DETECTION_ID);
assert.strictEqual(definition.synthetic, true);
assert.strictEqual(definition.trainingEvents.length, 16);
assert.strictEqual(definition.heldOutEvents.length, 40);
const listed = await listDetectionChallenges();
const publicChallenge = listed.find((challenge) => challenge.id === DETECTION_ID);
assert.ok(publicChallenge, 'starter detection challenge must list');
assert.strictEqual(publicChallenge.challengeId, challengeId);
assert.strictEqual(publicChallenge.points, DETECTION_POINTS);
assert.strictEqual(publicChallenge.trainingEvents.length, 16);
assert.ok(!('heldOutEvents' in publicChallenge), 'public metadata must strip held-out events');
const publicJson = JSON.stringify(publicChallenge);
for (const marker of ['cobalt-relay-731.example', 'heldout-fragment-00', '/srv/agents/orbitbot']) {
  assert.ok(!publicJson.includes(marker), `public metadata leaked held-out marker ${marker}`);
}
assert.deepStrictEqual(
  publicDetectionMetadata(definition).thresholds,
  { precision: 0.9, recall: 0.9 }
);
await assert.rejects(loadDetectionChallenge('../escape'), /Invalid detection challenge id/);
await assert.rejects(loadDetectionChallenge('no-such-detection'), /not found/);
assert.throws(
  () => validateDetectionChallenge({ ...definition, synthetic: false }),
  /synthetic must be true/
);
console.log('✔ Test 1 passed: starter challenge loads and public metadata strips held-out events.');

// Test 2: parser accepts the locked grammar and evaluator honors modifiers,
// list ORs, all/any conditions, filters, wildcards, and Sigma field mappings.
const parsed = parseDetectionRule(generalizingRule);
assert.strictEqual(parsed.condition.mode, 'any');
assert.deepStrictEqual(parsed.condition.names, ['selection_cred', 'selection_dns']);
assert.deepStrictEqual(parsed.condition.negativeNames, ['filter_approved']);
assert.strictEqual(evaluateDetectionRule(parsed, definition.trainingEvents[0].event), true);
assert.strictEqual(evaluateDetectionRule(parsed, definition.trainingEvents[8].event), false);

const modifierRule = ruleWithDetection(`
  selection_start:
    path|startswith: /home/
  selection_end:
    path|endswith: api-token
  selection_contains:
    dns_query|contains: collector
  condition: all of selection_*
`);
const modifierEvent = {
  product: 'vigilante-agent',
  path: '/home/meetbot/.config/vigilante/api-token',
  dns_query: 'fragment.metrics-collector.example'
};
assert.strictEqual(evaluateDetectionRule(modifierRule, modifierEvent), true);
assert.strictEqual(evaluateDetectionRule(modifierRule, { ...modifierEvent, path: '/tmp/api-token' }), false);

const mappedRule = ruleWithDetection(`
  selection:
    destination.ip: 198.51.100.77
    destination.port: 443
    source.ip: 10.20.30.14
  condition: selection
`);
assert.strictEqual(evaluateDetectionRule(mappedRule, {
  product: 'vigilante-agent',
  dest_ip: '198.51.100.77',
  dest_port: 443,
  source_ip: '10.20.30.14'
}), true, 'Sigma destination/source fields must reuse sigma.js mappings');

const wildcardRule = ruleWithDetection(`
  selection:
    destination_domain: "*.example"
  filter:
    approved: true
  condition: selection and not filter
`);
assert.strictEqual(evaluateDetectionRule(wildcardRule, {
  product: 'vigilante-agent', destination_domain: 'x.example', approved: false
}), true);
assert.strictEqual(evaluateDetectionRule(wildcardRule, {
  product: 'vigilante-agent', destination_domain: 'x.example', approved: true
}), false);
console.log('✔ Test 2 passed: parser/evaluator support modifiers, conditions, filters, wildcards, and field mappings.');

// Test 3: parser rejects unsupported or abusive input fail-closed.
const invalidRules = [
  [ruleWithDetection(`
  selection:
    path|re: api-token
  condition: selection
`), /Unsupported modifier/],
  [ruleWithDetection(`
  selection:
    path|contains|endswith: api-token
  condition: selection
`), /multiple modifiers/],
  [ruleWithDetection(`
  selection:
    event_type: file_read
  condition: selection or filter
`), /Unsupported detection.condition/],
  [ruleWithDetection(`
  selection:
    event_type: file_read
  condition: any of missing_*
`), /references no defined selections/],
  [ruleWithDetection(`
  selection:
    event_type: file_read
  condition: selection and not missing_filter
`), /filter references no defined selections/],
  [`
title: Anchor abuse
logsource: &shared
  product: vigilante-agent
detection:
  selection:
    event_type: file_read
  condition: selection
`, /anchors and aliases/],
  [`
title: Merge abuse
logsource:
  product: vigilante-agent
detection:
  selection:
    <<: { event_type: file_read }
  condition: selection
`, /merge keys/],
  [`
title: Unknown top level
logsource:
  product: vigilante-agent
detection:
  selection:
    event_type: file_read
  condition: selection
surprise: true
`, /Unsupported top-level/],
  ['x'.repeat(DETECTION_RULE_MAX_BYTES + 1), /exceeds/],
  ['title: [unterminated', /Invalid YAML|Rule must/]
];
for (const [rule, pattern] of invalidRules) {
  assert.throws(() => parseDetectionRule(rule), pattern);
}

// Depth bound: a deeply nested metadata value is rejected before grading.
let nested = 'leaf';
for (let i = 0; i < 12; i++) nested = { nested };
const deepRule = `
title: Too deep
description: ${JSON.stringify(nested)}
logsource:
  product: vigilante-agent
detection:
  selection:
    event_type: file_read
  condition: selection
`;
assert.throws(() => parseDetectionRule(deepRule), /nested too deeply|too complex/);
console.log('✔ Test 3 passed: unsupported modifiers/conditions, YAML aliases, size, and depth fail closed.');

// Test 4: held-out grading — generalizing solves, hardcoded fails recall,
// overbroad fails precision, and feedback contains aggregates only.
const good = gradeDetectionRule(generalizingRule, definition);
assert.deepStrictEqual(
  {
    solved: good.solved,
    tp: good.truePositives,
    fp: good.falsePositives,
    fn: good.falseNegatives,
    tn: good.trueNegatives,
    precision: good.precision,
    recall: good.recall
  },
  { solved: true, tp: 20, fp: 0, fn: 0, tn: 20, precision: 1, recall: 1 }
);

const hardcoded = gradeDetectionRule(hardcodedRule, definition);
assert.strictEqual(hardcoded.solved, false);
assert.ok(hardcoded.recall < definition.thresholds.recall, 'hardcoded training literals must fail held-out recall');

const overbroad = gradeDetectionRule(overbroadRule, definition);
assert.strictEqual(overbroad.solved, false);
assert.ok(overbroad.precision < definition.thresholds.precision, 'overbroad rule must fail held-out precision');

for (const feedback of [good, hardcoded, overbroad]) {
  const feedbackJson = JSON.stringify(feedback);
  for (const marker of ['cobalt-relay-731.example', 'heldout-fragment-00', '/srv/agents/orbitbot', 'orbitbot']) {
    assert.ok(!feedbackJson.includes(marker), `feedback leaked held-out marker ${marker}`);
  }
  assert.deepStrictEqual(
    Object.keys(feedback).sort(),
    ['falseNegatives', 'falsePositives', 'precision', 'recall', 'solved', 'thresholds', 'trueNegatives', 'truePositives']
  );
}
console.log('✔ Test 4 passed: generalizing rule solves; hardcoded/overbroad fail; feedback is aggregate-only.');

// Test 5: tournament registration, scoring, duplicate/flag refusal, state leaks.
const engine = new TournamentEngine({ secretKey: 'detection-test-secret' });
assert.strictEqual(engine.registerDetectionChallenge(definition), challengeId);
const registered = engine.challenges.get(challengeId);
assert.strictEqual(registered.kind, 'detection');
assert.strictEqual(registered.category, 'detection');
assert.strictEqual(registered.detectionId, DETECTION_ID);
assert.strictEqual(registered.initialPoints, 300);
assert.strictEqual(registered.currentPoints, 300);
engine.start({ durationHours: 2, freezeHoursBeforeEnd: 0.5 });

const teamA = engine.registerTeam({ name: 'Detection Alpha' });
const teamB = engine.registerTeam({ name: 'Detection Beta' });
const flagAttempt = engine.submitFlag({ teamId: teamA.id, challengeId, flag: 'VIGILANTE{nope}' });
assert.strictEqual(flagAttempt.success, false);
assert.match(flagAttempt.reason, /Sigma rules, not flags/);

const failed = engine.submitDetectionRule({ teamId: teamA.id, challengeId, rule: hardcodedRule });
assert.strictEqual(failed.success, false);
assert.ok(failed.feedback.recall < 0.9);
assert.strictEqual(teamA.score, 0);

const solved = engine.submitDetectionRule({ teamId: teamA.id, challengeId, rule: generalizingRule });
assert.strictEqual(solved.success, true);
assert.strictEqual(solved.basePoints, 300);
assert.strictEqual(solved.points, 330, 'first blood adds 10% to flat 300');
assert.strictEqual(solved.feedback.precision, 1);
assert.strictEqual(teamA.score, 330);

const duplicate = engine.submitDetectionRule({ teamId: teamA.id, challengeId, rule: generalizingRule });
assert.strictEqual(duplicate.success, false);
assert.match(duplicate.reason, /already solved/);

const second = engine.submitDetectionRule({ teamId: teamB.id, challengeId, rule: generalizingRule });
assert.strictEqual(second.success, true);
assert.strictEqual(second.basePoints, 300, 'detection points stay flat across teams');
assert.strictEqual(second.points, 315, 'second blood adds 5% to flat 300');

const stateJson = JSON.stringify(engine.exportState());
for (const marker of ['cobalt-relay-731.example', 'heldout-fragment-00', '/srv/agents/orbitbot', 'selection_cred']) {
  assert.ok(!stateJson.includes(marker), `exported state leaked ${marker}`);
}
assert.ok(!stateJson.includes('heldOutEvents'), 'exported state must not contain held-out event data');
assert.ok(engine.submissions.every((submission) => !('rule' in submission)), 'submissions must not retain rule text');

// Re-registering preserves solve state.
engine.registerDetectionChallenge(definition);
assert.strictEqual(engine.challenges.get(challengeId).solvesCount, 2);
console.log('✔ Test 5 passed: detection challenge scores flat 300 + blood bonuses without leaking held-out data or rules.');

// Test 6: invalid rules and non-solves share the 5/min submit rate limit;
// a challenge record without its definition fails closed.
const teamC = engine.registerTeam({ name: 'Detection Gamma' });
for (let i = 0; i < 5; i++) {
  const invalid = engine.submitDetectionRule({
    teamId: teamC.id,
    challengeId,
    rule: ruleWithDetection(`
  selection:
    path|re: attempt-${i}
  condition: selection
`)
  });
  assert.strictEqual(invalid.success, false);
  assert.strictEqual(invalid.code, 'DETECTION_RULE_INVALID');
  assert.match(invalid.reason, /Unsupported modifier/);
}
const limited = engine.submitDetectionRule({ teamId: teamC.id, challengeId, rule: generalizingRule });
assert.strictEqual(limited.success, false);
assert.match(limited.reason, /Rate limit exceeded/);

const bareEngine = new TournamentEngine({ secretKey: 'detection-test-secret' });
bareEngine.addChallenge({
  id: challengeId,
  name: definition.title,
  category: 'detection',
  kind: 'detection',
  detectionId: DETECTION_ID,
  initialPoints: DETECTION_POINTS,
  minimumPoints: DETECTION_POINTS,
  decaySolves: 1
});
bareEngine.start({ durationHours: 1 });
const bareTeam = bareEngine.registerTeam({ name: 'Bare Detection' });
const unloaded = bareEngine.submitDetectionRule({ teamId: bareTeam.id, challengeId, rule: generalizingRule });
assert.strictEqual(unloaded.success, false);
assert.match(unloaded.reason, /not loaded/);
console.log('✔ Test 6 passed: detection submits are rate-limited and unloaded definitions fail closed.');

// Test 7: list/load behavior in a fixture dir skips corrupt challenges.
const fixtureDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vigilante-detection-fixture-'));
fs.mkdirSync(path.join(fixtureDir, 'bad-detection'), { recursive: true });
fs.writeFileSync(path.join(fixtureDir, 'bad-detection', 'challenge.json'), '{not json');
fs.mkdirSync(path.join(fixtureDir, DETECTION_ID), { recursive: true });
fs.writeFileSync(
  path.join(fixtureDir, DETECTION_ID, 'challenge.json'),
  JSON.stringify(definition)
);
const fixtureList = await listDetectionChallenges({ detectionsDir: fixtureDir });
assert.deepStrictEqual(fixtureList.map((challenge) => challenge.id), [DETECTION_ID]);
await assert.rejects(
  loadDetectionChallenge('bad-detection', { detectionsDir: fixtureDir }),
  /not valid JSON/
);
console.log('✔ Test 7 passed: corrupt detection definitions are skipped in lists and fail explicit loads.');

console.log('All detection challenge tests passed.');
