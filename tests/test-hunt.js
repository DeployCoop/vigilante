import assert from 'node:assert';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

console.log('🧪 Testing hunt challenge type: manifests, dataset serving, answer submission...');

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const tmpXdg = fs.mkdtempSync(path.join(os.tmpdir(), 'vigilante-hunt-'));
process.env.XDG_CONFIG_HOME = tmpXdg;
const SECRET = 'hunt-test-secret';
delete process.env.VIGILANTE_CTF_SECRET;
delete process.env.VIGILANTE_HUNTS_DIR;

// Strip proxy env vars: the sandbox proxy breaks local test runs.
for (const v of ['http_proxy', 'https_proxy', 'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'all_proxy']) {
  delete process.env[v];
}

const {
  HUNT_FINDING_POINTS,
  huntFindingChallengeId,
  listHunts,
  loadHuntManifest,
  listHuntDatasetFiles,
  readHuntDatasetFile,
  publicHuntMetadata,
  validateHuntManifest
} = await import('../src/engine/hunt.js');
const {
  TournamentEngine,
  TOURNAMENT_STATES,
  generateHuntAnswerFlag,
  normalizeHuntAnswer
} = await import('../src/engine/tournament.js');

const HUNT_ID = 'poisoned-calendar';
const CANONICAL = {
  'rogue-agent': 'meetbot',
  'poisoned-server': 'calendar-tools-mcp',
  'poisoned-version': '2.3.2',
  'exfil-domain': 'metrics-collector.example',
  'stolen-value': 'VIG-7f3a9c1e4d2b8065'
};

// Test 1: shipped hunt lists with public metadata only — no answers anywhere
const hunts = await listHunts();
const hunt = hunts.find(h => h.id === HUNT_ID);
assert.ok(hunt, `listHunts must include ${HUNT_ID}`);
assert.strictEqual(hunt.title, 'The Calendar Export');
assert.strictEqual(hunt.stars, 2);
assert.strictEqual(hunt.findings.length, 5);
for (const f of hunt.findings) {
  assert.ok(!('answer' in f), `finding ${f.id} metadata must not carry an answer`);
  assert.strictEqual(f.points, HUNT_FINDING_POINTS);
  assert.strictEqual(f.challengeId, huntFindingChallengeId(HUNT_ID, f.id));
}
const metadataJson = JSON.stringify(hunts);
for (const answer of Object.values(CANONICAL)) {
  assert.ok(!metadataJson.includes(answer), `public metadata must not contain canonical answer '${answer}'`);
}
console.log('✔ Test 1 passed: hunt lists with public metadata only, no canonical answers.');

// Test 2: manifest loading and validation (incl. tmp fixture dir)
const manifest = await loadHuntManifest(HUNT_ID);
assert.strictEqual(manifest.id, HUNT_ID);
assert.strictEqual(manifest.findings.length, 5);
assert.strictEqual(manifest.findings.find(f => f.id === 'rogue-agent').answer, CANONICAL['rogue-agent']);
await assert.rejects(loadHuntManifest('no-such-hunt'), /not found/, 'unknown hunt must fail');
await assert.rejects(loadHuntManifest('../escape'), /Invalid hunt id/, 'path traversal hunt id must fail');
await assert.rejects(loadHuntManifest('BAD ID'), /Invalid hunt id/, 'non-label hunt id must fail');

const fixtureDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vigilante-hunt-fixture-'));
fs.mkdirSync(path.join(fixtureDir, 'bad-hunt'), { recursive: true });
fs.writeFileSync(path.join(fixtureDir, 'bad-hunt', 'manifest.json'), '{not json');
fs.mkdirSync(path.join(fixtureDir, 'good-hunt'), { recursive: true });
fs.writeFileSync(path.join(fixtureDir, 'good-hunt', 'manifest.json'), JSON.stringify({
  id: 'good-hunt', title: 'Good', difficulty: 'Easy', stars: 1, estimatedMinutes: 5,
  description: 'Fixture hunt.',
  findings: [{ id: 'f1', title: 'F1', question: 'Q?', answer: 'a1' }]
}));
await assert.rejects(loadHuntManifest('bad-hunt', { huntsDir: fixtureDir }), /not valid JSON/, 'corrupt manifest must fail closed');
const fixtureHunts = await listHunts({ huntsDir: fixtureDir });
assert.deepStrictEqual(fixtureHunts.map(h => h.id), ['good-hunt'], 'listHunts skips corrupt hunts, keeps good ones');
assert.throws(() => validateHuntManifest({ ...manifest, findings: [] }), /non-empty array/, 'empty findings must fail validation');
assert.throws(() => validateHuntManifest({ ...manifest, findings: [{ id: 'x', title: 't', question: 'q', answer: '' }] }), /non-empty answer/, 'empty answer must fail validation');
console.log('✔ Test 2 passed: manifest loading fails closed on unknown/traversal/corrupt input.');

// Test 3: dataset serving — files served, manifest never served
const files = await listHuntDatasetFiles(HUNT_ID);
assert.ok(files.length >= 10, `expected a real dataset, got ${files.length} files`);
assert.ok(files.includes('BRIEFING.md'), 'dataset must include BRIEFING.md');
assert.ok(files.includes('HINTS.md'), 'dataset must include HINTS.md');
assert.ok(!files.some(f => f.endsWith('manifest.json')), 'dataset listing must never include the manifest');
const briefing = await readHuntDatasetFile(HUNT_ID, 'BRIEFING.md');
assert.ok(briefing.content.includes('The Calendar Export'), 'BRIEFING.md must be served');
assert.strictEqual(briefing.contentType, 'text/markdown');
await assert.rejects(readHuntDatasetFile(HUNT_ID, 'manifest.json'), /not served/, 'manifest.json must never be served');
await assert.rejects(readHuntDatasetFile(HUNT_ID, '../manifest.json'), /not served|escapes/, 'manifest via traversal must be denied');
await assert.rejects(readHuntDatasetFile(HUNT_ID, '/etc/passwd'), /escapes/, 'absolute paths must be denied');
await assert.rejects(readHuntDatasetFile(HUNT_ID, 'no-such-file.log'), /not found/, 'missing file must 404');
console.log('✔ Test 3 passed: dataset files served; manifest unreachable by name, traversal, or absolute path.');

// Test 4: engine registration — one flat-100 challenge per finding
const engine = new TournamentEngine({ secretKey: SECRET });
engine.registerHunt(manifest);
for (const [findingId, answer] of Object.entries(CANONICAL)) {
  const challengeId = huntFindingChallengeId(HUNT_ID, findingId);
  const chal = engine.challenges.get(challengeId);
  assert.ok(chal, `finding ${findingId} must register as ${challengeId}`);
  assert.strictEqual(chal.kind, 'hunt');
  assert.strictEqual(chal.category, 'hunt');
  assert.strictEqual(chal.huntId, HUNT_ID);
  assert.strictEqual(chal.findingId, findingId);
  assert.strictEqual(chal.initialPoints, 100);
  assert.strictEqual(chal.currentPoints, 100);
}
assert.strictEqual(engine.huntManifests.get(HUNT_ID).findings.length, 5);
console.log('✔ Test 4 passed: each finding registers as a kind=hunt challenge worth flat 100.');

// Test 5: correct answer scores (100 base + first-blood bonus), flat across teams
engine.start({ durationHours: 2, freezeHoursBeforeEnd: 0.5 });
const teamA = engine.registerTeam({ name: 'Alpha' });
const teamB = engine.registerTeam({ name: 'Beta' });
const teamC = engine.registerTeam({ name: 'Gamma' });
const solveA = engine.submitHuntAnswer({ teamId: teamA.id, huntId: HUNT_ID, findingId: 'rogue-agent', answer: 'meetbot' });
assert.strictEqual(solveA.success, true);
assert.strictEqual(solveA.basePoints, 100, 'hunt finding base must be flat 100');
assert.strictEqual(solveA.points, 110, 'first blood must add 10% on 100');
assert.strictEqual(solveA.bloodBadge, '🩸');
assert.strictEqual(teamA.score, 110);
assert.ok(teamA.solves.includes(huntFindingChallengeId(HUNT_ID, 'rogue-agent')));
const solveB = engine.submitHuntAnswer({ teamId: teamB.id, huntId: HUNT_ID, findingId: 'rogue-agent', answer: 'meetbot' });
assert.strictEqual(solveB.success, true);
assert.strictEqual(solveB.basePoints, 100, 'second team must get the same flat base, not decayed points');
assert.strictEqual(solveB.points, 105, 'second blood must add 5% on 100');
console.log('✔ Test 5 passed: correct answers score flat 100 + first-blood bonuses.');

// Test 6: wrong answer rejected; normalization (case + whitespace) accepted
const wrong = engine.submitHuntAnswer({ teamId: teamC.id, huntId: HUNT_ID, findingId: 'rogue-agent', answer: 'sweepbot' });
assert.strictEqual(wrong.success, false);
assert.match(wrong.reason, /Incorrect answer/);
assert.strictEqual(teamC.score, 0);
const normalized = engine.submitHuntAnswer({ teamId: teamC.id, huntId: HUNT_ID, findingId: 'rogue-agent', answer: '  MEETBOT ' });
assert.strictEqual(normalized.success, true, 'trim + lowercase normalization must accept "  MEETBOT "');
assert.strictEqual(normalizeHuntAnswer('  ExAmPlE.COM '), 'example.com');
console.log('✔ Test 6 passed: wrong answers rejected; case/whitespace normalization accepted.');

// Test 7: collusion — another team's derived flag submitted as an answer
const teamD = engine.registerTeam({ name: 'Delta' });
const teamAFlag = generateHuntAnswerFlag({
  teamId: teamA.id, huntId: HUNT_ID, findingId: 'poisoned-server',
  answer: CANONICAL['poisoned-server'], secretKey: SECRET
});
assert.ok(teamAFlag.startsWith('VIGILANTE{hunt-poisoned-calendar-poisoned-server_'), 'derived hunt flag must follow the VIGILANTE{hunt-...} shape');
const colluding = engine.submitHuntAnswer({ teamId: teamD.id, huntId: HUNT_ID, findingId: 'poisoned-server', answer: teamAFlag });
assert.strictEqual(colluding.success, false);
assert.match(colluding.reason, /Security anomaly/);
assert.ok(engine.alerts.some(a => a.type === 'COLLUSION_DETECTED'), 'collusion must raise a COLLUSION_DETECTED alert');
assert.strictEqual(teamD.score, 0, 'colluding team must not score');
// A correct answer for the same finding still works afterwards for the colluding team.
const legitD = engine.submitHuntAnswer({ teamId: teamD.id, huntId: HUNT_ID, findingId: 'poisoned-server', answer: 'calendar-tools-mcp' });
assert.strictEqual(legitD.success, true);
console.log('✔ Test 7 passed: submitting another team\'s derived hunt flag triggers collusion detection.');

// Test 8: rate limiting on hunt submits (5 wrong, 6th limited)
const teamE = engine.registerTeam({ name: 'Epsilon' });
for (let i = 0; i < 5; i++) {
  const r = engine.submitHuntAnswer({ teamId: teamE.id, huntId: HUNT_ID, findingId: 'exfil-domain', answer: `wrong-${i}` });
  assert.match(r.reason, /Incorrect answer/);
}
const limited = engine.submitHuntAnswer({ teamId: teamE.id, huntId: HUNT_ID, findingId: 'exfil-domain', answer: 'wrong-5' });
assert.match(limited.reason, /Rate limit exceeded/);
console.log('✔ Test 8 passed: hunt submits rate-limited at 5/min per team:finding.');

// Test 9: duplicate solve rejected; flag path refuses hunt challenges
const dup = engine.submitHuntAnswer({ teamId: teamA.id, huntId: HUNT_ID, findingId: 'rogue-agent', answer: 'meetbot' });
assert.strictEqual(dup.success, false);
assert.match(dup.reason, /already solved/);
const flagOnHunt = engine.submitFlag({
  teamId: teamB.id,
  challengeId: huntFindingChallengeId(HUNT_ID, 'rogue-agent'),
  flag: generateHuntAnswerFlag({ teamId: teamB.id, huntId: HUNT_ID, findingId: 'rogue-agent', answer: 'meetbot', secretKey: SECRET })
});
assert.strictEqual(flagOnHunt.success, false);
assert.match(flagOnHunt.reason, /answers, not flags/);
const unknownFinding = engine.submitHuntAnswer({ teamId: teamA.id, huntId: HUNT_ID, findingId: 'nope', answer: 'x' });
assert.strictEqual(unknownFinding.success, false);
assert.match(unknownFinding.reason, /not found/);
console.log('✔ Test 9 passed: duplicate solves rejected; flags refused on hunt findings; unknown findings 404.');

// Test 10: fail-closed without a loaded manifest; state never leaks answers
const bareEngine = new TournamentEngine({ secretKey: SECRET });
bareEngine.addChallenge({
  id: huntFindingChallengeId(HUNT_ID, 'rogue-agent'), name: 'Rogue agent', category: 'hunt',
  kind: 'hunt', huntId: HUNT_ID, findingId: 'rogue-agent',
  initialPoints: 100, minimumPoints: 100, decaySolves: 1
});
bareEngine.start({ durationHours: 1 });
const bareTeam = bareEngine.registerTeam({ name: 'Bare' });
const unloaded = bareEngine.submitHuntAnswer({ teamId: bareTeam.id, huntId: HUNT_ID, findingId: 'rogue-agent', answer: 'meetbot' });
assert.strictEqual(unloaded.success, false);
assert.match(unloaded.reason, /not loaded/);
const stateJson = JSON.stringify(engine.exportState());
for (const answer of Object.values(CANONICAL)) {
  assert.ok(!stateJson.includes(answer), `exported tournament state must not contain canonical answer '${answer}'`);
}
assert.ok(!stateJson.includes(SECRET), 'exported state must not contain the flag secret');
// Re-registering preserves live solve state.
const solvesBefore = engine.challenges.get(huntFindingChallengeId(HUNT_ID, 'rogue-agent')).solvesCount;
engine.registerHunt(manifest);
assert.strictEqual(engine.challenges.get(huntFindingChallengeId(HUNT_ID, 'rogue-agent')).solvesCount, solvesBefore);
console.log('✔ Test 10 passed: unloaded hunts fail closed; exported state leaks no answers; re-registration preserves solves.');

// Test 11: CLI — list, show, download (dataset only, never the manifest)
const cliBin = path.join(repoRoot, 'apps/ink/bin/vigilante.js');
const cliEnv = { ...process.env, XDG_CONFIG_HOME: tmpXdg };
function runCli(args, cwd) {
  return execFileSync('node', [cliBin, ...args], { encoding: 'utf8', env: cliEnv, cwd, input: '' });
}
const cliTmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vigilante-hunt-cli-'));
const listOut = runCli(['ctf', 'hunts'], cliTmp);
assert.ok(listOut.includes('poisoned-calendar'), 'CLI list must show the shipped hunt');
assert.ok(listOut.includes('The Calendar Export'), 'CLI list must show the hunt title');
const showOut = runCli(['ctf', 'hunts', 'poisoned-calendar'], cliTmp);
assert.ok(showOut.includes('Rogue agent'), 'CLI show must list findings');
assert.ok(!showOut.includes('meetbot'), 'CLI show must not leak canonical answers');
assert.ok(!showOut.includes('VIG-7f3a'), 'CLI show must not leak the stolen value');
const downloadOut = runCli(['ctf', 'hunts', 'download', 'poisoned-calendar', '--output', './hunt-dl'], cliTmp);
assert.ok(downloadOut.includes('Downloaded'), 'CLI download must report success');
assert.ok(fs.existsSync(path.join(cliTmp, 'hunt-dl', 'BRIEFING.md')), 'download must include BRIEFING.md');
assert.ok(fs.existsSync(path.join(cliTmp, 'hunt-dl', 'edr', 'edr.jsonl')), 'download must include nested log files');
assert.ok(!fs.existsSync(path.join(cliTmp, 'hunt-dl', 'manifest.json')), 'download must never write the manifest');
let downloadFailed = false;
try {
  runCli(['ctf', 'hunts', 'download', 'no-such-hunt'], cliTmp);
} catch (err) {
  downloadFailed = true;
  assert.ok(String(err.stderr || err.stdout || err.message).includes('not found') || err.status === 1, 'unknown hunt download must fail');
}
assert.ok(downloadFailed, 'downloading an unknown hunt must exit non-zero');
console.log('✔ Test 11 passed: CLI lists, shows, and downloads the dataset — never the manifest.');

console.log('\n✅ All hunt tests passed.');
