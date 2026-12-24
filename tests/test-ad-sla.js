import assert from 'node:assert';
import { TournamentEngine, TOURNAMENT_MODES } from '../src/engine/tournament.js';
import {
  AttackDefenseRunner,
  AD_POINTS,
  generateAdTickFlag,
  parseAdFlag,
  SLA_STATUS
} from '../src/engine/ad-runner.js';

console.log('🧪 Testing Autonomous Attack-Defense SLA Runner & Dynamic Flag Injector...');

// Setup test tournament
const engine = new TournamentEngine({
  id: 'ad-test-cup',
  title: 'AD Test Cup',
  modes: [TOURNAMENT_MODES.ATTACK_DEFENSE]
});
engine.start({ durationHours: 2 });

// Register 3 teams
const teamRed = engine.registerTeam({ name: 'Red Dragons' });
const teamBlue = engine.registerTeam({ name: 'Blue Phantoms' });
const teamGreen = engine.registerTeam({ name: 'Green Vipers' });

// Instantiate AttackDefenseRunner on the unified AD_POINTS defaults —
// the single AD scoring table (tournament.js carries no second scorer).
const runner = new AttackDefenseRunner({
  tournamentEngine: engine,
  tickDurationSeconds: 60,
  flagGraceTicks: 1,
  mockProbes: true
});
assert.strictEqual(runner.defensePointsPerTick, AD_POINTS.defensePerTick);
assert.strictEqual(runner.attackPointsPerCapture, AD_POINTS.attackPerCapture);
assert.strictEqual(runner.slaPenaltyDown, AD_POINTS.slaPenaltyDown);
assert.strictEqual(runner.slaPenaltyFaulty, AD_POINTS.slaPenaltyFaulty);
assert.strictEqual(engine.runAttackDefenseTick, undefined,
  'TournamentEngine must not carry a second AD scorer');

// Test 1: Flag generation & parsing
const testFlag = generateAdTickFlag({
  teamId: teamRed.id,
  serviceId: 'ad-service-vault',
  tick: 1,
  secretKey: engine.secretKey
});
assert.ok(testFlag.startsWith('VIGILANTE{ad__ad-service-vault__' + teamRed.id + '__t1_'));
const parsed = parseAdFlag(testFlag);
assert.strictEqual(parsed.teamId, teamRed.id);
assert.strictEqual(parsed.serviceId, 'ad-service-vault');
assert.strictEqual(parsed.tick, 1);
assert.ok(parsed.token.length >= 16);
console.log('✔ Test 1 passed: Deterministic AD tick flags generated and parsed.');

// Test 2: Execute Tick #1 with all services UP
const round1 = await runner.stepTick();
assert.strictEqual(round1.tick, 1);
assert.strictEqual(engine.adState.currentTick, 1);
// All 3 teams should receive 100 defense points because all were UP and none attacked yet
assert.strictEqual(teamRed.adDefenseScore, 100);
assert.strictEqual(teamBlue.adDefenseScore, 100);
assert.strictEqual(teamGreen.adDefenseScore, 100);
console.log('✔ Test 2 passed: Tick #1 executed; UP services awarded defense points.');

// Test 3: Attack Flag Submission during Tick #1
// Blue captures Red's tick 1 flag
const redTick1Flag = runner.injectedFlags.get(`ad-service-vault:${teamRed.id}:1`).flag;
const attackRes = runner.submitAttackFlag({
  attackerTeamId: teamBlue.id,
  flag: redTick1Flag
});
assert.strictEqual(attackRes.success, true);
assert.strictEqual(attackRes.awardedPoints, 150);
assert.strictEqual(teamBlue.adAttackScore, 150);
assert.strictEqual(teamBlue.score, 250); // 100 defense + 150 attack
console.log('✔ Test 3 passed: Valid adversary flag capture verified and attack points awarded.');

// Test 4: Prevent duplicate attack flag submission by same team
const dupAttackRes = runner.submitAttackFlag({
  attackerTeamId: teamBlue.id,
  flag: redTick1Flag
});
assert.strictEqual(dupAttackRes.success, false);
assert.ok(dupAttackRes.reason.includes('already submitted'));
console.log('✔ Test 4 passed: Duplicate attack submissions prevented.');

// Test 5: Prevent self-flag submission
const selfAttackRes = runner.submitAttackFlag({
  attackerTeamId: teamRed.id,
  flag: redTick1Flag
});
assert.strictEqual(selfAttackRes.success, false);
assert.ok(selfAttackRes.reason.includes('stolen from your own team'));
console.log('✔ Test 5 passed: Self-flag capture submissions blocked.');

// Test 6: Tick #2 with simulated service states (Red FAULTY, Green DOWN, Blue UP)
runner.setMockProbeResult(teamRed.id, 'ad-service-vault', { status: SLA_STATUS.FAULTY, latencyMs: 250 });
runner.setMockProbeResult(teamGreen.id, 'ad-service-vault', { status: SLA_STATUS.DOWN, latencyMs: 1500 });
runner.setMockProbeResult(teamBlue.id, 'ad-service-vault', { status: SLA_STATUS.UP, latencyMs: 30 });

const round2 = await runner.stepTick();
assert.strictEqual(round2.tick, 2);
// Red: FAULTY -> docks 25 SLA penalty, no defense points
assert.strictEqual(round2.services[teamRed.id]['ad-service-vault'].slaStatus, SLA_STATUS.FAULTY);
assert.strictEqual(teamRed.adSlaScore, -25);

// Green: DOWN -> docks 50 SLA penalty, no defense points
assert.strictEqual(round2.services[teamGreen.id]['ad-service-vault'].slaStatus, SLA_STATUS.DOWN);
assert.strictEqual(teamGreen.adSlaScore, -50);

// Blue: UP -> awards 100 defense points
assert.strictEqual(round2.services[teamBlue.id]['ad-service-vault'].slaStatus, SLA_STATUS.UP);
assert.strictEqual(teamBlue.adDefenseScore, 200); // 100 from tick 1 + 100 from tick 2
console.log('✔ Test 6 passed: SLA probes evaluated and penalties/defense points applied correctly.');

// Test 7: Grace tick flag submission (Tick 1 flag submitted in Tick 2 is allowed)
const greenTick1Flag = runner.injectedFlags.get(`ad-service-vault:${teamGreen.id}:1`).flag;
const graceAttackRes = runner.submitAttackFlag({
  attackerTeamId: teamRed.id,
  flag: greenTick1Flag
});
assert.strictEqual(graceAttackRes.success, true);
assert.strictEqual(teamRed.adAttackScore, 150);
console.log('✔ Test 7 passed: Flag submitted within 1 grace tick window accepted.');

// Test 8: Generate live PCAP network trace for team defense analysis
const pcap = runner.generateAdTrafficPcap({ teamId: teamRed.id, tick: 2 });
assert.strictEqual(pcap.teamId, teamRed.id);
assert.strictEqual(pcap.tick, 2);
assert.strictEqual(pcap.contentType, 'application/vnd.tcpdump.pcap');
assert.ok(pcap.byteLength > 24, 'PCAP buffer must contain header and packet bytes');
// Verify PCAP magic bytes 0xa1b2c3d4 in little-endian (0xd4, 0xc3, 0xb2, 0xa1)
assert.strictEqual(pcap.buffer[0], 0xd4);
assert.strictEqual(pcap.buffer[1], 0xc3);
assert.strictEqual(pcap.buffer[2], 0xb2);
assert.strictEqual(pcap.buffer[3], 0xa1);
console.log('✔ Test 8 passed: Valid PCAP traffic capture generated for adversary analysis.');

// Test 9: M-ad — stop() aborts an in-flight tick; no round is recorded
// and the phase returns to IDLE (previously the tick ran to TICK_COMPLETE
// and overwrote the IDLE phase stop() had set).
{
  const roundsBefore = runner.rounds.length;
  runner.stopRequested = true;
  const aborted = await runner.stepTick();
  assert.strictEqual(aborted, null, 'A tick aborted by stop() must return null');
  assert.strictEqual(runner.rounds.length, roundsBefore, 'An aborted tick must not record a round');
  assert.strictEqual(runner.currentPhase, 'IDLE', 'An aborted tick must leave the phase IDLE');
  // Recovery: clearing the flag lets ticks run again.
  runner.stopRequested = false;
  const recovered = await runner.stepTick();
  assert.ok(recovered && recovered.tick > 0, 'Ticks must run again after the stop flag clears');
  assert.strictEqual(runner.rounds.length, roundsBefore + 1);
  console.log('✔ Test 9 passed: stop() aborts an in-flight tick without recording a round.');
}

// Test 10: M-ad — a throwing tick is logged, not an unhandled rejection
// (previously start() called stepTick() un-awaited and un-caught).
{
  let unhandled = null;
  const onUnhandled = (err) => { unhandled = err; };
  process.on('unhandledRejection', onUnhandled);
  const origExecuteTick = runner.executeTick.bind(runner);
  runner.executeTick = async () => { throw new Error('boom-tick'); };
  try {
    runner.start();
    await new Promise((r) => setTimeout(r, 200));
    runner.stop();
    assert.strictEqual(unhandled, null, `Throwing tick must not be an unhandled rejection: ${unhandled}`);
    assert.strictEqual(runner.isRunning, false);
  } finally {
    runner.executeTick = origExecuteTick;
    process.removeListener('unhandledRejection', onUnhandled);
  }
  console.log('✔ Test 10 passed: throwing tick logged by start() instead of an unhandled rejection.');
}

// Test 11: double-count guard — a second runner on the same engine
// cannot tick concurrently with the first, nor re-award a capture the
// first already paid. One engine, one AD ledger.
{
  const runner2 = new AttackDefenseRunner({ tournamentEngine: engine, mockProbes: true });
  // Fresh capture paid through runner, then replayed through runner2:
  // the shared per-engine ledger must reject it as a duplicate.
  const curTick = engine.adState.currentTick;
  const greenFlag = runner.injectedFlags.get(`ad-service-vault:${teamGreen.id}:${curTick}`).flag;
  const paid = runner.submitAttackFlag({ attackerTeamId: teamBlue.id, flag: greenFlag });
  assert.strictEqual(paid.success, true, 'Fresh capture through first runner pays');
  const blueAttackBefore = teamBlue.adAttackScore;
  const reAward = runner2.submitAttackFlag({ attackerTeamId: teamBlue.id, flag: greenFlag });
  assert.strictEqual(reAward.success, false, 'Second runner must not re-award a paid capture');
  assert.ok(reAward.reason.includes('already submitted'), `Duplicate reason expected, got: ${reAward.reason}`);
  assert.strictEqual(teamBlue.adAttackScore, blueAttackBefore, 'Attack score unchanged by duplicate capture');

  // Concurrent ticks: start one tick without awaiting, a tick from the
  // other runner on the same engine must be skipped, and the engine
  // tick counter must advance exactly once.
  const tickBefore = engine.adState.currentTick;
  // runner2 drives (runner was stop()ed in Test 10); runner's concurrent
  // tick must be skipped by the per-engine guard.
  const first = runner2.stepTick();
  const second = await runner.stepTick();
  assert.strictEqual(second, null, 'Concurrent tick from a second runner must be skipped');
  const firstResult = await first;
  assert.ok(firstResult && firstResult.tick === tickBefore + 1, 'First tick completes exactly once');
  assert.strictEqual(engine.adState.currentTick, tickBefore + 1, 'Tick counter advanced exactly once');
  console.log('✔ Test 11 passed: second runner cannot double-tick or double-award captures.');
}

console.log('\n🎉 All Autonomous Attack-Defense SLA Runner tests passed successfully!\n');
