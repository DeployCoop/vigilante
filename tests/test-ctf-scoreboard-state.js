import assert from 'node:assert';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import React from 'react';
import { render } from 'ink';
import {
  TournamentEngine,
  generateTeamDynamicFlag,
  TOURNAMENT_STATES
} from '../src/engine/tournament.js';
import {
  loadTournamentEngineFromDisk,
  getTournamentStateFile
} from '../src/engine/tournament-state.js';
import { loadHuntManifest } from '../src/engine/hunt.js';
import { KCTFView } from '../src/ui/KCTFView.js';

console.log('🧪 Testing persisted tournament state loader (live scoreboard data)...');

// All state lives in a throwaway config dir: the loader must read exactly
// the file the web portal writes (<configDir>/ctf-tournament.json) and
// nothing else.
const tempConfigDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-ctf-state-test-'));
process.env.VIGILANTE_CONFIG_DIR = tempConfigDir;

// Test 1: No state file persisted yet -> null, not fabricated standings.
assert.strictEqual(await loadTournamentEngineFromDisk(), null);
console.log('✔ Test 1 passed: no state file returns null (no fabricated tournament).');

// Test 2: Unreadable state file (invalid JSON) -> null.
await fs.writeFile(getTournamentStateFile(), '{not json', 'utf8');
assert.strictEqual(await loadTournamentEngineFromDisk(), null);
console.log('✔ Test 2 passed: corrupt state file returns null.');

// Test 3: A real persisted tournament round-trips with live standings.
// Build a tournament the way the web layer does (seeded templates, two
// teams, one scored solve, a KoTH claim + tick, an AD tick), persist via
// exportState(), then load it back through the loader.
const writer = new TournamentEngine({
  id: 'vigilante-kctf-arena',
  title: 'Vigilante kCTF Cyber Range Tournament',
  secretKey: 'test-scoreboard-secret'
});
for (const chal of [
  { id: 'web-flag-leak', name: 'Web Flag Leak', category: 'web', difficulty: 'Easy', port: 8080, protocol: 'TCP' },
  { id: 'pwn-nsjail-echo', name: 'pwn nsjail echo', category: 'pwn', difficulty: 'Medium', port: 31337, protocol: 'TCP' }
]) {
  writer.addChallenge({ ...chal, defaultFlag: null, isDynamicFlag: true, description: '', hints: [], wave: 1 });
}
writer.start({ durationHours: 4, freezeHoursBeforeEnd: 1 });
const teamA = writer.registerTeam({ name: 'AlphaTeam', email: 'a@example.com' });
const teamB = writer.registerTeam({ name: 'BetaTeam', email: 'b@example.com' });
const flagA = generateTeamDynamicFlag({ teamId: teamA.id, challengeId: 'web-flag-leak', secretKey: 'test-scoreboard-secret' });
const solved = writer.submitFlag({ teamId: teamA.id, challengeId: 'web-flag-leak', flag: flagA });
assert.strictEqual(solved.success, true, 'Fixture solve must score');
assert.strictEqual(solved.points, 550, 'First blood on a 500-point challenge earns 500 + 10%');
const claim = writer.claimHill({ hillId: 'citadel-01', teamId: teamB.id, proofToken: writer.getHillProofToken('citadel-01') });
assert.strictEqual(claim.success, true, 'Fixture hill claim must succeed');
const kothTick = writer.runKothTick();
assert.strictEqual(kothTick.awards[0].kingName, 'BetaTeam', 'KoTH tick must award the live king');
// AD state as the runner would have left it after one tick (the runner
// is the only AD scorer; this fixture tests the persistence round-trip,
// not scoring — see test-ad-sla.js for the unified point table).
writer.adState.currentTick = 1;
writer.adState.tickHistory.push({ tick: 1, startedAt: new Date().toISOString(), services: {}, captures: [], completedAt: new Date().toISOString() });

await fs.writeFile(getTournamentStateFile(), JSON.stringify(writer.exportState(), null, 2), 'utf8');
const loaded = await loadTournamentEngineFromDisk();
assert.ok(loaded, 'Persisted state must load');
assert.strictEqual(loaded.state, TOURNAMENT_STATES.ACTIVE, 'Saved tournament state must survive');
const board = loaded.getLeaderboard();
assert.strictEqual(board.length, 2, 'Both teams must appear on the leaderboard');
assert.strictEqual(board[0].name, 'AlphaTeam', 'Highest scorer ranks first');
assert.strictEqual(board[0].totalScore, 550, 'Leaderboard must carry the real scored total');
assert.strictEqual(board[0].solvesCount, 1, 'Leaderboard must carry the real solve count');
assert.strictEqual(board[1].name, 'BetaTeam', 'Second team ranks second');
assert.strictEqual(board[1].kothScore, 25, 'Leaderboard must carry the real KoTH points');
assert.strictEqual(loaded.kothState.hills[0].currentKing, teamB.id, 'KoTH king must survive the round-trip');
assert.strictEqual(loaded.teams.get(teamB.id).name, 'BetaTeam', 'King id must resolve to a real team name');
assert.strictEqual(loaded.adState.currentTick, 1, 'AD tick counter must survive the round-trip');
const matrix = loaded.getSolveMatrix();
assert.strictEqual(matrix.matrix.length, 2, 'Solve matrix must cover both teams');
const alphaRow = matrix.matrix.find(r => r.teamName === 'AlphaTeam');
assert.strictEqual(alphaRow.challenges['web-flag-leak'].solved, true, 'Matrix must show the real solve');
assert.strictEqual(alphaRow.challenges['web-flag-leak'].points, 550, 'Matrix must carry the real solve points');
assert.strictEqual(alphaRow.challenges['pwn-nsjail-echo'].solved, false, 'Matrix must not fabricate unsolved cells');
assert.strictEqual(loaded.solves.length, 1, 'Recent solves must round-trip');
assert.strictEqual(loaded.solves[0].teamName, 'AlphaTeam', 'Solve record must keep the real team name');
console.log('✔ Test 3 passed: persisted tournament loads with live leaderboard, KoTH king, AD tick, and solve matrix.');

// Test 4: A persisted tournament with zero teams loads as an empty
// board — the surfaces render "no teams registered", not demo data.
await fs.writeFile(getTournamentStateFile(), JSON.stringify({
  ...writer.exportState(),
  teams: [],
  solves: [],
  announcements: []
}, null, 2), 'utf8');
const empty = await loadTournamentEngineFromDisk();
assert.ok(empty, 'Empty-team state must still load');
assert.deepStrictEqual(empty.getLeaderboard(), [], 'Empty tournament must have an empty leaderboard');
assert.strictEqual(empty.solves.length, 0, 'Empty tournament must have no solves');
console.log('✔ Test 4 passed: zero-team tournament loads as an empty board, never demo standings.');

// Test 5: Restored teams carry no token (exportState strips them), and the
// loader never reintroduces one.
const reloaded = await loadTournamentEngineFromDisk();
assert.ok(reloaded);
for (const team of reloaded.teams.values()) {
  assert.strictEqual(team.token, undefined, 'Restored team must not carry a token');
}
console.log('✔ Test 5 passed: restored teams carry no tokens.');

// Test 6: KCTFView mounts headless with a persisted state file present
// (the render-smoke pattern from test-threats.js Test 8). The tournament
// tab reads the same state file through the loader; a mount must not
// throw even with no cluster behind it.
assert.ok(typeof KCTFView === 'function' || typeof KCTFView === 'object', 'KCTFView must be a React component');
const appInstance = render(React.createElement(KCTFView, { domain: 'vigilante.local' }));
assert.ok(appInstance);
appInstance.unmount();
console.log('✔ Test 6 passed: KCTFView renders headless with persisted tournament state present.');

// Test 7: Hunt findings seed into the loader's engine, so the restored
// solve matrix includes hunt columns and saved hunt solves restore.
const huntWriter = new TournamentEngine({
  id: 'vigilante-kctf-arena',
  title: 'Vigilante kCTF Cyber Range Tournament',
  secretKey: 'test-scoreboard-secret'
});
const huntManifest = await loadHuntManifest('poisoned-calendar');
huntWriter.registerHunt(huntManifest);
huntWriter.start({ durationHours: 4, freezeHoursBeforeEnd: 1 });
const huntTeam = huntWriter.registerTeam({ name: 'HuntTeam', email: 'h@example.com' });
const huntSolve = huntWriter.submitHuntAnswer({ teamId: huntTeam.id, huntId: 'poisoned-calendar', findingId: 'rogue-agent', answer: '  MEETBOT ' });
assert.strictEqual(huntSolve.success, true, 'Fixture hunt answer must score');
assert.strictEqual(huntSolve.points, 110, 'First-blood hunt finding earns 100 + 10%');
await fs.writeFile(getTournamentStateFile(), JSON.stringify(huntWriter.exportState(), null, 2), 'utf8');
const huntLoaded = await loadTournamentEngineFromDisk();
assert.ok(huntLoaded, 'Persisted hunt state must load');
const huntMatrix = huntLoaded.getSolveMatrix();
const huntRow = huntMatrix.matrix.find(r => r.teamName === 'HuntTeam');
assert.ok(huntRow, 'Hunt team must appear in the matrix');
assert.strictEqual(huntRow.challenges['hunt-poisoned-calendar-rogue-agent'].solved, true, 'Matrix must show the real hunt solve');
assert.strictEqual(huntRow.challenges['hunt-poisoned-calendar-rogue-agent'].points, 110, 'Matrix must carry the real hunt points');
assert.strictEqual(huntLoaded.getLeaderboard()[0].totalScore, 110, 'Leaderboard must carry the real hunt total');
console.log('✔ Test 7 passed: hunt findings seed into the loader and restore with live solves.');

await fs.rm(tempConfigDir, { recursive: true, force: true });
console.log('✅ All tournament-state loader tests passed!');
