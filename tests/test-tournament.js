import assert from 'node:assert';
import {
  TournamentEngine,
  calculateDynamicPoints,
  generateTeamDynamicFlag,
  TOURNAMENT_MODES,
  TOURNAMENT_STATES
} from '../src/engine/tournament.js';
import { AttackDefenseRunner, AD_POINTS, SLA_STATUS } from '../src/engine/ad-runner.js';

console.log('🧪 Testing Multi-Mode Tournament Engine (Jeopardy, Attack-Defense, KotH)...');

// Test 1: Dynamic points calculation
assert.strictEqual(calculateDynamicPoints({ initialPoints: 500, minimumPoints: 100, decaySolves: 30, solveCount: 0 }), 500);
assert.strictEqual(calculateDynamicPoints({ initialPoints: 500, minimumPoints: 100, decaySolves: 30, solveCount: 1 }), 500);
const midDecay = calculateDynamicPoints({ initialPoints: 500, minimumPoints: 100, decaySolves: 30, solveCount: 15 });
assert.ok(midDecay < 500 && midDecay > 100, `Mid decay points must be between 100 and 500: got ${midDecay}`);
assert.strictEqual(calculateDynamicPoints({ initialPoints: 500, minimumPoints: 100, decaySolves: 30, solveCount: 30 }), 100);
assert.strictEqual(calculateDynamicPoints({ initialPoints: 500, minimumPoints: 100, decaySolves: 30, solveCount: 50 }), 100);
console.log('✔ Test 1 passed: Dynamic decay scoring algorithm validated.');

// Test 2: Per-team dynamic flag generation
const flagTeamA = generateTeamDynamicFlag({ teamId: 'team_01', challengeId: 'pwn-rop', secretKey: 'topsecret' });
const flagTeamB = generateTeamDynamicFlag({ teamId: 'team_02', challengeId: 'pwn-rop', secretKey: 'topsecret' });
assert.ok(flagTeamA.startsWith('VIGILANTE{pwn-rop_team_01_'));
assert.ok(flagTeamB.startsWith('VIGILANTE{pwn-rop_team_02_'));
assert.notStrictEqual(flagTeamA, flagTeamB, 'Team flags must be cryptographically distinct');
console.log('✔ Test 2 passed: Deterministic per-team dynamic flags generated and differentiated.');

// Test 3: Tournament instantiation & Team registration
const engine = new TournamentEngine({
  id: 'cup-2026',
  title: 'Vigilante Invitational CTF',
  initialPoints: 500,
  minimumPoints: 100,
  decaySolves: 20
});
assert.strictEqual(engine.state, TOURNAMENT_STATES.DRAFT);
const team1 = engine.registerTeam({ name: 'CyberWarriors', email: 'team1@example.com' });
const team2 = engine.registerTeam({ name: 'BitBusters', email: 'team2@example.com' });
assert.ok(team1.id && team1.token);
assert.strictEqual(engine.teams.size, 2);
console.log('✔ Test 3 passed: Team registration and token generation succeeded.');

// Test 4: Duplicate team name protection
assert.throws(() => {
  engine.registerTeam({ name: 'Cyberwarriors' });
}, /already registered/);
console.log('✔ Test 4 passed: Duplicate team registration prevented.');

// Test 5: Challenge catalog & Tournament startup
const chal1 = engine.addChallenge({
  id: 'web-sqli',
  name: 'SQLi Directory',
  category: 'web',
  port: 8082,
  isDynamicFlag: true
});
const chal2 = engine.addChallenge({
  id: 'pwn-nsjail',
  name: 'nsjail Echo',
  category: 'pwn',
  port: 31337,
  isDynamicFlag: true
});
engine.start({ durationHours: 2, freezeHoursBeforeEnd: 0.5 });
assert.strictEqual(engine.state, TOURNAMENT_STATES.ACTIVE);
assert.ok(engine.startTime && engine.endTime);
console.log('✔ Test 5 passed: Tournament started and challenges indexed.');

// Test 6: First Blood solve & dynamic flag submission
const flag1 = generateTeamDynamicFlag({ teamId: team1.id, challengeId: 'web-sqli', secretKey: engine.secretKey });
const solveResult1 = engine.submitFlag({ teamId: team1.id, challengeId: 'web-sqli', flag: flag1 });
assert.strictEqual(solveResult1.success, true);
assert.strictEqual(solveResult1.bloodBadge, '🩸', 'First solve must receive First Blood badge');
assert.ok(solveResult1.firstBloodBonus > 0, 'First solve must earn blood bonus');
assert.strictEqual(team1.solves.length, 1);
console.log(`✔ Test 6 passed: Team 1 achieved First Blood on web-sqli (+${solveResult1.points} pts).`);

// Test 7: Anti-cheat collusion detection (Flag sharing)
const solveCollusion = engine.submitFlag({
  teamId: team2.id,
  challengeId: 'web-sqli',
  flag: flag1 // Team 2 submitting Team 1's flag!
});
assert.strictEqual(solveCollusion.success, false);
assert.ok(solveCollusion.reason.includes('Security anomaly'), 'Must reject shared dynamic flags');
assert.strictEqual(engine.alerts.length, 1);
assert.strictEqual(engine.alerts[0].type, 'COLLUSION_DETECTED');
console.log('✔ Test 7 passed: Anti-cheat detected and blocked dynamic flag sharing between teams.');

// Test 8: Attack-Defense tick via the single AD scorer. The engine
// itself must not score AD: a second tick on TournamentEngine
// (+10/+5) once shared adState with the runner's table and would have
// double-counted standings had both run.
assert.strictEqual(engine.runAttackDefenseTick, undefined,
  'TournamentEngine must not carry a second AD scorer');
{
  const runner = new AttackDefenseRunner({ tournamentEngine: engine, mockProbes: true });
  runner.setMockProbeResult(team1.id, 'ad-service-vault', { status: SLA_STATUS.UP, latencyMs: 30 });
  runner.setMockProbeResult(team2.id, 'ad-service-vault', { status: SLA_STATUS.DOWN, latencyMs: 1500 });
  const defBefore = team1.adDefenseScore;
  const slaBefore = team2.adSlaScore;
  const tickResult = await runner.stepTick();
  assert.strictEqual(tickResult.tick, 1);
  assert.strictEqual(team1.adDefenseScore - defBefore, AD_POINTS.defensePerTick,
    'UP + uncaptured awards the unified defense points');
  assert.strictEqual(team2.adSlaScore - slaBefore, -AD_POINTS.slaPenaltyDown,
    'DOWN docks the unified SLA penalty and awards no defense');
  console.log('✔ Test 8 passed: AD tick scored once, on the unified AD_POINTS table.');
}

// Test 9: King of the Hill (KotH) Claim & Tick
// Claims require the hill's current proof token (see test-integrity-leftovers
// for the rejection/rotation cases); the old no-token claim enshrined E11.
const claimRes = engine.claimHill({ hillId: 'citadel-01', teamId: team2.id, proofToken: engine.getHillProofToken('citadel-01') });
assert.strictEqual(claimRes.success, true);
assert.strictEqual(claimRes.king, 'BitBusters');
const kothTick = engine.runKothTick();
assert.strictEqual(kothTick.tick, 1);
assert.strictEqual(kothTick.awards[0].kingName, 'BitBusters');
assert.strictEqual(kothTick.awards[0].points, 25);
console.log('✔ Test 9 passed: King of the Hill claimed and tick awarded crown points.');

// Test 10: Leaderboard sorting & tie-breaking
const leaderboard = engine.getLeaderboard();
assert.strictEqual(leaderboard.length, 2);
assert.strictEqual(leaderboard[0].rank, 1);
assert.ok(leaderboard[0].totalScore >= leaderboard[1].totalScore);
console.log(`✔ Test 10 passed: Leaderboard computed. #1: ${leaderboard[0].name} (${leaderboard[0].totalScore} pts).`);

// Test 11: Live Event Bus Subscription & Broadcast
const capturedEvents = [];
engine.onEvent((ev) => capturedEvents.push(ev));
engine.broadcastEvent('ADMIN_BROADCAST', { message: 'Tournament final hour commencing!' });
assert.strictEqual(capturedEvents.length, 1);
assert.strictEqual(capturedEvents[0].type, 'ADMIN_BROADCAST');
assert.strictEqual(capturedEvents[0].message, 'Tournament final hour commencing!');
console.log('✔ Test 11 passed: Live event bus publishes and broadcasts tournament notifications.');

// Test 12: Socratic Hint Unlock & Score Penalty
const scoreBeforeHint = team1.score;
const hintRes = engine.unlockHint({ teamId: team1.id, challengeId: 'pwn-nsjail', tier: 2 });
assert.strictEqual(hintRes.success, true);
assert.strictEqual(hintRes.tier, 2);
assert.strictEqual(hintRes.penaltyPoints, 50); // 10% of 500 initial points
assert.strictEqual(team1.score, scoreBeforeHint - 50);
console.log(`✔ Test 12 passed: Tier 2 Socratic hint unlocked with accurate point deduction (-${hintRes.penaltyPoints} pts).`);

// Test 13: Time-Series Score Curves & Solve Matrix
const curveData = engine.getScoreProgressionData();
assert.strictEqual(curveData.length, 2);
const svg = engine.renderScoreCurvesSvg();
assert.ok(svg.includes('<svg'));
assert.ok(svg.includes('<polyline'));
assert.ok(svg.includes('POINTS'));

const matrix = engine.getSolveMatrix();
assert.strictEqual(matrix.challenges.length, 2);
assert.strictEqual(matrix.matrix.length, 2);
assert.strictEqual(matrix.matrix[0].challenges['web-sqli'].solved, true);
assert.strictEqual(matrix.matrix[0].challenges['web-sqli'].badge, '🩸');
console.log('✔ Test 13 passed: Time-series score curve SVG rendered and 2D solve matrix generated.');

// Test 14: M-histories — submitFlag rate limit uses the per-pair window,
// not a filter over the whole submissions array (O(n) per submit).
{
  // team1 has not submitted to pwn-nsjail yet: a fresh rate-limit pair.
  const wrong = 'VIGILANTE{wrong-flag}';
  for (let i = 0; i < 5; i++) {
    const r = engine.submitFlag({ teamId: team1.id, challengeId: 'pwn-nsjail', flag: wrong });
    assert.strictEqual(r.success, false);
    assert.ok(r.reason.includes('Incorrect flag'), `Attempt ${i + 1} must be an incorrect-flag rejection, got: ${r.reason}`);
  }
  const limited = engine.submitFlag({ teamId: team1.id, challengeId: 'pwn-nsjail', flag: wrong });
  assert.strictEqual(limited.success, false);
  assert.ok(limited.reason.includes('Rate limit exceeded'), `6th submit must be rate-limited, got: ${limited.reason}`);
  const window = engine.recentSubmissions.get(`${team1.id}:pwn-nsjail`);
  assert.strictEqual(window.length, 5, `Rate window must hold exactly 5 timestamps, got ${window.length}`);
  console.log('✔ Test 14 passed: submitFlag rate limit enforced from the per-pair window.');
}

// Test 15: M-histories — submissions/solves/tickHistory are capped to the
// most recent entries instead of growing for the life of the tournament.
{
  // Pre-fill past the caps (earlier tests already added a few entries);
  // one more submit/solve/tick must prune back to exactly the cap.
  for (let i = 0; i < 5000; i++) {
    engine.submissions.push({ teamId: 'seed', challengeId: 'seed', flag: 'seed', isCorrect: false, timestamp: 0 });
    engine.solves.push({ teamId: 'seed', challengeId: 'seed', timestamp: 0 });
  }
  assert.ok(engine.submissions.length > 5000);
  assert.ok(engine.solves.length > 5000);
  // A fresh pair (team2/pwn-nsjail) so the rate window does not block.
  const wrongRes = engine.submitFlag({ teamId: team2.id, challengeId: 'pwn-nsjail', flag: 'VIGILANTE{wrong-flag}' });
  assert.strictEqual(wrongRes.success, false);
  assert.strictEqual(engine.submissions.length, 5000, `submissions must stay capped at 5000, got ${engine.submissions.length}`);
  assert.strictEqual(engine.submissions[4999].teamId, team2.id, 'The newest submission must survive the prune');
  const goodFlag = generateTeamDynamicFlag({ teamId: team2.id, challengeId: 'pwn-nsjail', secretKey: engine.secretKey });
  const solveRes = engine.submitFlag({ teamId: team2.id, challengeId: 'pwn-nsjail', flag: goodFlag });
  assert.strictEqual(solveRes.success, true);
  assert.strictEqual(engine.solves.length, 5000, `solves must stay capped at 5000, got ${engine.solves.length}`);
  assert.strictEqual(engine.solves[4999].teamId, team2.id, 'The newest solve must survive the prune');
  // Tick history: 505 runner ticks must leave exactly the 500 most recent.
  const capRunner = new AttackDefenseRunner({ tournamentEngine: engine, mockProbes: true });
  for (let i = 0; i < 505; i++) {
    await capRunner.stepTick();
  }
  assert.strictEqual(engine.adState.tickHistory.length, 500, `tickHistory must stay capped at 500, got ${engine.adState.tickHistory.length}`);
  console.log('✔ Test 15 passed: submissions/solves/tickHistory capped at 5000/5000/500.');
}

// Test 16: R49 — a DOWN service awards no defense points and docks the
// SLA penalty (fail-closed, not fail-open), submitted flags are never
// retained, and flag comparison is constant-time (an equal-length
// wrong flag must still fail).
{
  const eng2 = new TournamentEngine({
    id: 'cup-2026-r49',
    title: 'R49 probe',
    initialPoints: 500,
    minimumPoints: 100,
    decaySolves: 20
  });
  const tA = eng2.registerTeam({ name: 'Alpha' });
  const tB = eng2.registerTeam({ name: 'Beta' });
  eng2.addChallenge({ id: 'web-sqli', name: 'SQLi', category: 'web', port: 8082, isDynamicFlag: true });
  eng2.start({ durationHours: 2, freezeHoursBeforeEnd: 0.5 });

  const runner2 = new AttackDefenseRunner({ tournamentEngine: eng2, mockProbes: true });
  runner2.setMockProbeResult(tA.id, 'ad-service-vault', { status: SLA_STATUS.DOWN, latencyMs: 1500 });
  runner2.setMockProbeResult(tB.id, 'ad-service-vault', { status: SLA_STATUS.DOWN, latencyMs: 1500 });
  await runner2.stepTick();
  assert.strictEqual(tA.adDefenseScore, 0, 'DOWN service must award no defense points');
  assert.strictEqual(tA.adSlaScore, -AD_POINTS.slaPenaltyDown, 'DOWN service docks the SLA penalty');
  assert.strictEqual(tA.score, 0, 'Total score is floored at 0 after penalties');
  runner2.setMockProbeResult(tA.id, 'ad-service-vault', { status: SLA_STATUS.UP, latencyMs: 30 });
  await runner2.stepTick();
  assert.strictEqual(tA.adDefenseScore, AD_POINTS.defensePerTick, 'UP + uncaptured awards unified defense points');
  assert.strictEqual(tA.adSlaScore, -AD_POINTS.slaPenaltyDown, 'UP tick adds no SLA award on top of defense');

  const realFlag = generateTeamDynamicFlag({ teamId: tA.id, challengeId: 'web-sqli', secretKey: eng2.secretKey });
  const mid = Math.floor(realFlag.length / 2);
  const wrongSameLen = realFlag.slice(0, mid) + (realFlag[mid] === 'a' ? 'b' : 'a') + realFlag.slice(mid + 1);
  assert.strictEqual(wrongSameLen.length, realFlag.length, 'Test precondition: wrong flag must be the same length');
  const wrongRes = eng2.submitFlag({ teamId: tA.id, challengeId: 'web-sqli', flag: wrongSameLen });
  assert.strictEqual(wrongRes.success, false);
  assert.ok(wrongRes.reason.includes('Incorrect flag'), `Equal-length wrong flag must be rejected, got: ${wrongRes.reason}`);
  const recordedWrong = eng2.submissions[eng2.submissions.length - 1];
  assert.strictEqual(recordedWrong.isCorrect, false);
  assert.ok(!('flag' in recordedWrong), 'Submission records must not retain the submitted flag value');
  const goodRes = eng2.submitFlag({ teamId: tA.id, challengeId: 'web-sqli', flag: realFlag });
  assert.strictEqual(goodRes.success, true, 'Correct flag must still solve');
  const recordedGood = eng2.submissions[eng2.submissions.length - 1];
  assert.strictEqual(recordedGood.isCorrect, true);
  assert.ok(!('flag' in recordedGood), 'Submission records must not retain even a correct flag value');
  console.log('✔ Test 16 passed: DOWN awards no defense; flags are compared constant-time and never retained.');
}

// Test 17: R29 — exportState strips live credentials: team tokens and
// challenge default flags must never reach the persisted state file.
{
  const state = engine.exportState();
  const dumped = JSON.stringify(state);
  assert.ok(!dumped.includes(team1.token), 'exportState must not contain team tokens');
  for (const c of engine.challenges.values()) {
    assert.ok(c.defaultFlag, `Test precondition: challenge ${c.id} carries a defaultFlag`);
    assert.ok(!dumped.includes(c.defaultFlag), `exportState must not contain defaultFlag for ${c.id}`);
  }
  // Stripping is export-only: the live engine still holds its tokens
  // and flags (getTeam by token and flag verification keep working).
  assert.ok(team1.token && team1.token.startsWith('tk_'), 'Live engine must keep the team token in memory');
  assert.ok(engine.challenges.get('web-sqli').defaultFlag, 'Live engine must keep the defaultFlag in memory');
  console.log('✔ Test 17 passed: exportState strips team tokens and challenge default flags.');
}

// Test 18: operator registration validation — bounded, fail-closed,
// with machine-readable error codes for the web route's 400/409 split.
{
  const eng3 = new TournamentEngine({ id: 'reg-probe', title: 'Registration probe' });
  const expectCode = (input, code, label) => {
    assert.throws(
      () => eng3.registerTeam(input),
      (err) => err.code === code,
      `${label} must throw ${code}`
    );
  };
  expectCode({}, 'TEAM_INVALID', 'Missing name');
  expectCode({ name: '   ' }, 'TEAM_INVALID', 'Whitespace-only name');
  expectCode({ name: 'x'.repeat(65) }, 'TEAM_INVALID', 'Overlong name');
  expectCode({ name: 'Bad\u0007Name' }, 'TEAM_INVALID', 'Control character in name');
  expectCode({ name: 'Ok', email: 'not-an-email' }, 'TEAM_INVALID', 'Malformed email');
  expectCode({ name: 'Ok', members: 'alice' }, 'TEAM_INVALID', 'Members not an array');
  expectCode({ name: 'Ok', members: Array(21).fill('m') }, 'TEAM_INVALID', 'Too many members');
  expectCode({ name: 'Ok', members: [''] }, 'TEAM_INVALID', 'Empty member name');
  expectCode({ name: 'Ok', members: ['y'.repeat(65)] }, 'TEAM_INVALID', 'Overlong member name');
  assert.strictEqual(eng3.teams.size, 0, 'Rejected registrations must not create teams');

  const ok = eng3.registerTeam({ name: '  Trimmed Team  ', email: ' lead@example.com ', members: [' alice ', 'bob'] });
  assert.strictEqual(ok.name, 'Trimmed Team', 'Name is trimmed');
  assert.strictEqual(ok.email, 'lead@example.com', 'Email is trimmed');
  assert.deepStrictEqual(ok.members, ['alice', 'bob'], 'Members are trimmed');
  assert.ok(ok.token.startsWith('tk_'), 'Token issued at registration');
  expectCode({ name: 'trimmed team' }, 'TEAM_EXISTS', 'Duplicate name (case-insensitive)');
  console.log('✔ Test 18 passed: registration validation bounded with TEAM_INVALID/TEAM_EXISTS codes.');
}

console.log('\n🎉 All Multi-Mode Tournament Engine tests passed successfully!\n');
