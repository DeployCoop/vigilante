// B4 engine-honesty regression tests (2026-12-21 hunt CDE-1..8,
// FG-10/13/14). Pure-function assertions only: no cluster, no network,
// no scanner execution. Script style like the other tests/*.js suites.
import assert from 'node:assert';
import { validateReadOnlySql, capDataLakeQuery, MAX_DATALAKE_QUERY_ROWS }
  from '../packages/vigilante_lib/src/engine/datalake.js';
import { parseNucleiOutputWithStats }
  from '../packages/vigilante_lib/src/engine/nuclei.js';
import { parseKubeBenchOutput, parseKubeHunterOutput }
  from '../packages/vigilante_lib/src/engine/kubeaudit.js';
import { gvmCliCommand } from '../packages/vigilante_lib/src/engine/openvas.js';
import { compileYaraRule, scanProcessMemory, generateYaraMemoryReport }
  from '../packages/vigilante_lib/src/engine/yarascan.js';
import { calculatePurpleScorecard }
  from '../packages/vigilante_lib/src/engine/purpleteam.js';
import { buildCompositeAttackGraph, calculateBlastRadius, findShortestAttackPath }
  from '../packages/vigilante_lib/src/engine/attackgraph.js';
import { parseFalcoEvent } from '../packages/vigilante_lib/src/engine/falco.js';
import { validateArtexUrl, isArtexTargetWithinScope, createArtexCampaign }
  from '../packages/vigilante_lib/src/engine/artex.js';
import { validateSuricataRulesContent, matchUrlIndicator, readBoundedJsonCache }
  from '../packages/vigilante_lib/src/engine/cti.js';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

async function runTests() {
  console.log('🧪 Testing B4 engine honesty (CDE-1..8, FG-10/13/14)...');

  // CDE-1: comma-join-with-alias allowlist bypass and variants.
  for (const bad of [
    'SELECT * FROM security_events AS e, sqlite_master',
    'SELECT * FROM security_events e, sqlite_master',
    'SELECT * FROM security_events, sqlite_master',
    'SELECT * FROM (SELECT * FROM security_events) e, sqlite_master',
    'SELECT * FROM security_events AS e(x), sqlite_master',
    'SELECT * FROM sqlite_master',
    'SELECT * FROM "sqlite_master"',
    "SELECT * FROM security_events JOIN sqlite_master ON 1=1",
    'SELECT * FROM security_events UNION SELECT * FROM sqlite_master',
    'SELECT * FROM security_events AS "where", sqlite_master',
    'SELECT * FROM (VALUES (1))',
    "SELECT * FROM '/etc/passwd'"
  ]) {
    assert.throws(() => validateReadOnlySql(bad), /Rejected SQL/, `must reject: ${bad}`);
  }
  for (const good of [
    'SELECT * FROM security_events',
    'SELECT * FROM security_events AS e WHERE e.severity = \'limit\'',
    'SELECT * FROM "security_events" e JOIN security_events f ON e.id = f.id',
    'SELECT count(*) FROM (SELECT * FROM security_events) sub',
    "SELECT * FROM security_events WHERE indicator IN ('a', 'b') GROUP BY event_type"
  ]) {
    assert.doesNotThrow(() => validateReadOnlySql(good), `must accept: ${good}`);
  }
  console.log('✔ CDE-1: comma-join/alias/subquery table-allowlist bypasses rejected, legit queries accepted.');

  // CDE-3 (still-suspected runtime, defensive fix): quoted function names.
  for (const bad of [
    'SELECT "readfile"(\'/etc/passwd\') FROM security_events',
    'SELECT `writefile`(\'/tmp/x\', \'y\') FROM security_events',
    'SELECT [load_extension](\'x\') FROM security_events',
    'SELECT "count"(*) FROM security_events',
    'SELECT readfile(\'/etc/passwd\') FROM security_events',
    'SELECT randomblob(1000000000) FROM security_events'
  ]) {
    assert.throws(() => validateReadOnlySql(bad), /Rejected SQL/, `must reject: ${bad}`);
  }
  console.log('✔ CDE-3: quoted function names rejected outright.');

  // CDE-2: row cap always wraps, clamping inner LIMIT / literal 'limit'.
  assert.strictEqual(
    capDataLakeQuery('SELECT * FROM security_events LIMIT 999999999'),
    `SELECT * FROM (SELECT * FROM security_events LIMIT 999999999) LIMIT ${MAX_DATALAKE_QUERY_ROWS}`);
  assert.ok(capDataLakeQuery("SELECT * FROM security_events WHERE indicator='limit'")
    .endsWith(`LIMIT ${MAX_DATALAKE_QUERY_ROWS}`));
  console.log('✔ CDE-2: capDataLakeQuery always wraps with the outer LIMIT.');

  // CDE-4: parsers report malformed output instead of clean empties.
  const nuclei = parseNucleiOutputWithStats('{"template-id":"x","info":{"severity":"high"}}\n{broken json\n');
  assert.strictEqual(nuclei.findings.length, 1);
  assert.strictEqual(nuclei.malformedLines, 1);
  assert.ok(parseKubeBenchOutput('{nope').parseError, 'kube-bench malformed JSON must set parseError');
  assert.ok(parseKubeBenchOutput('').parseError, 'kube-bench empty output must set parseError');
  assert.ok(parseKubeHunterOutput('not json').parseError, 'kube-hunter malformed JSON must set parseError');
  assert.strictEqual(parseKubeBenchOutput(JSON.stringify({ Controls: [] })).parseError, null);
  console.log('✔ CDE-4: nuclei/kubeaudit parsers surface malformed output.');

  // CDE-5: password never in the gvm-cli command string.
  const cmd = gvmCliCommand('admin', '<get_version/>');
  assert.ok(!cmd.includes('--gmp-password'), 'no password flag in argv at all (CDE-5 residual closed)');
  assert.ok(cmd.includes('read -r GVM_PW'), 'password is read from stdin');
  assert.ok(cmd.includes('--config="$GVM_CFG"'), 'credentials come from the mktemp config file');
  assert.ok(!cmd.includes('--gmp-username'), 'username also moves into the config, not argv');
  assert.ok(cmd.includes('umask 077') && cmd.includes('mktemp') && cmd.includes("trap 'rm -f"), 'config is 0600 mktemp, removed by trap');
  console.log('✔ CDE-5: gvmCliCommand carries no password; stdin delivery.');

  // CDE-6: zero rules != CLEAN; buffer source flagged.
  const zeroRules = await scanProcessMemory(1, [], { memoryBuffer: Buffer.from('hello') });
  assert.strictEqual(zeroRules.status, 'UNKNOWN');
  assert.strictEqual(zeroRules.rulesApplied, 0);
  assert.strictEqual(zeroRules.memorySource, 'caller-supplied-buffer');
  assert.strictEqual(zeroRules.pidAttribution, 'unverified');
  const rule = compileYaraRule({
    name: 'r', strings: [{ id: '$a', type: 'text', value: 'needle' }], condition: 'any of them'
  });
  const clean = await scanProcessMemory(1, [rule], { memoryBuffer: Buffer.from('haystack') });
  assert.strictEqual(clean.status, 'CLEAN');
  assert.strictEqual(clean.rulesApplied, 1);
  assert.strictEqual(generateYaraMemoryReport(zeroRules).summary.status, 'UNKNOWN');
  assert.strictEqual(generateYaraMemoryReport(clean).summary.memorySource, 'caller-supplied-buffer');
  console.log('✔ CDE-6: yarascan CLEAN requires >=1 rule; buffer source flagged.');

  // CDE-7: purpleteam scorecard + attack graph synthetic flags.
  const scorecard = calculatePurpleScorecard({
    metrics: { mttdSec: 4, mttrSec: 6 }, isContained: true,
    containmentStep: 1, timeline: [{ redAgent: { techniqueId: 'T1046' } }]
  });
  assert.strictEqual(scorecard.synthetic, true);
  assert.strictEqual(scorecard.simulated, true);
  const graph = buildCompositeAttackGraph();
  assert.strictEqual(graph.synthetic, true);
  assert.strictEqual(graph.dataSource, 'default-simulated-graph');
  assert.ok(graph.nodes.every(n => n.synthetic === true));
  assert.strictEqual(calculateBlastRadius('ext-attacker', graph).synthetic, true);
  assert.strictEqual(findShortestAttackPath('ext-attacker', 'sa-cluster-admin', graph).synthetic, true);
  const realGraph = buildCompositeAttackGraph(
    [{ ip: '10.0.0.5', hostname: 'db', openPorts: [] }], [], []);
  assert.strictEqual(realGraph.synthetic, false);
  console.log('✔ CDE-7: purpleteam/attackgraph synthetic flags present.');

  // CDE-8: falco fabricated attribution / unknown priority.
  const unknown = parseFalcoEvent({ rule: 'X', priority: 'Bogus', output_fields: {} });
  assert.strictEqual(unknown.severity, 'UNKNOWN');
  assert.strictEqual(unknown.user, null);
  assert.strictEqual(unknown.namespace, null);
  assert.strictEqual(unknown.pod, null);
  const noPriority = parseFalcoEvent({ rule: 'X', output_fields: { 'user.name': 'alice' } });
  assert.strictEqual(noPriority.severity, 'UNKNOWN');
  assert.strictEqual(noPriority.priority, null);
  assert.strictEqual(noPriority.user, 'alice');
  const plain = parseFalcoEvent('some plain text line');
  assert.strictEqual(plain.severity, 'UNKNOWN');
  assert.strictEqual(plain.user, null);
  assert.strictEqual(plain.rule, null);
  assert.ok(plain.parseError);
  console.log('✔ CDE-8: falco parse nulls attribution, UNKNOWN severity.');

  // FG-10: exact-host scope, wildcard opt-in, operator allowlist.
  assert.strictEqual(isArtexTargetWithinScope('example.com', 'example.com'), true);
  assert.strictEqual(isArtexTargetWithinScope('evil.example.com', 'example.com'), false);
  assert.strictEqual(isArtexTargetWithinScope('evil.example.com', '*.example.com'), true);
  assert.strictEqual(isArtexTargetWithinScope('example.com', '*.example.com'), false);
  await assert.rejects(
    createArtexCampaign({ name: 'x', target: 'example.com', scope: ['example.com'] },
      { allowedTargets: [], dnsLookup: async () => [{ address: '93.184.216.34' }] }),
    /operator allowlist/);
  await assert.rejects(
    createArtexCampaign({ name: 'x', target: 'evil.example.com', scope: ['*.example.com'] },
      { allowedTargets: ['example.com'], dnsLookup: async () => [{ address: '93.184.216.34' }] }),
    /operator allowlist/);
  await assert.rejects(
    createArtexCampaign({ name: 'x', target: 'metadata.example.com', scope: ['metadata.example.com'] },
      { allowedTargets: ['metadata.example.com'], dnsLookup: async () => [{ address: '169.254.169.254' }] }),
    /resolves to blocked/);
  await assert.rejects(
    createArtexCampaign({ name: 'x', target: '2852039166', scope: ['2852039166'] },
      { allowedTargets: ['2852039166'] }),
    /non-canonical/);
  assert.ok(validateArtexUrl('https://example.com/artex'));
  console.log('✔ FG-10: ARTEX exact-host scope, allowlist, DNS resolve-and-check.');

  // FG-13: pass/var restricted unpinned, allowed when pinned-vetted.
  const passRule = 'pass tcp any any -> any any (msg:"whitelist"; sid:1; rev:1;)\n';
  const varLine = 'var HOME_NET [0.0.0.0/0]\n';
  const alertRule = 'alert tcp any any -> any any (msg:"ok"; sid:2; rev:1;)\n';
  assert.deepStrictEqual(validateSuricataRulesContent(alertRule), []);
  assert.deepStrictEqual(validateSuricataRulesContent(passRule), [1]);
  assert.deepStrictEqual(validateSuricataRulesContent(varLine), [1]);
  assert.deepStrictEqual(
    validateSuricataRulesContent(passRule + varLine, { allowPassAndVar: true }), []);
  console.log('✔ FG-13: ET pass/var rejected unpinned, allowed pinned.');

  // FG-14: exact/host URL matching, no substring; future-mtime cache.
  const urls = ['http://evil.example/payload.exe', 'https://c2.example/beacon'];
  assert.strictEqual(matchUrlIndicator('http://evil.example/payload.exe', urls).matchType, 'exact-url');
  assert.strictEqual(matchUrlIndicator('http://evil.example/other', urls).matchType, 'host');
  assert.strictEqual(matchUrlIndicator('evil.example', urls).matchType, 'host');
  assert.strictEqual(matchUrlIndicator('payload.exe', urls), null);
  assert.strictEqual(matchUrlIndicator('http://not-evil.example/payload.exe', urls), null);
  assert.strictEqual(matchUrlIndicator('http://evil.example.evil.com/payload.exe', urls), null);
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-b4-cti-'));
  try {
    const cacheFile = path.join(dir, 'cache.json');
    await fs.writeFile(cacheFile, JSON.stringify(['1.2.3.4']), 'utf8');
    const future = new Date(Date.now() + 24 * 60 * 60 * 1000);
    await fs.utimes(cacheFile, future, future);
    assert.strictEqual(await readBoundedJsonCache(cacheFile, { maxBytes: 1024 }), null,
      'future-mtime cache must not be immortal');
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
  console.log('✔ FG-14: CTI exact/host matching; future-mtime cache rejected.');

  console.log('🎉 ALL B4 ENGINE-HONESTY TESTS PASSED SUCCESSFULLY!\n');
}

runTests().catch(err => {
  console.error('❌ B4 engine-honesty test failure:', err);
  process.exit(1);
});
