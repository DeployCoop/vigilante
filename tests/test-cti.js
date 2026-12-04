import assert from 'node:assert';
import http from 'node:http';
import {
  syncFeodoTrackerC2,
  syncUrlhausThreats,
  matchCtiIndicators,
  updateSuricataRules,
  validateSuricataRulesContent,
  fetchTextCapped
} from '../src/engine/cti.js';

async function runTests() {
  console.log('🧪 Testing Cyber Threat Intelligence (CTI) & Feed Sync...');

  // Test 1: Feodo Tracker C2 Sync
  const feodo = await syncFeodoTrackerC2();
  assert(feodo && typeof feodo.count === 'number');
  assert(Array.isArray(feodo.indicators) && feodo.indicators.length > 0);
  assert(feodo.source === 'abuse.ch Feodo Tracker');
  console.log(`✔ Test 1 passed: syncFeodoTrackerC2 synced ${feodo.count} C2 indicators.`);

  // Test 2: URLhaus Malicious URLs Sync
  const urlhaus = await syncUrlhausThreats();
  assert(urlhaus && typeof urlhaus.count === 'number');
  assert(Array.isArray(urlhaus.indicators) && urlhaus.indicators.length > 0);
  assert(urlhaus.source === 'abuse.ch URLhaus');
  console.log(`✔ Test 2 passed: syncUrlhausThreats synced ${urlhaus.count} malicious threat indicators.`);

  // Test 3: Match CTI Indicators against incoming traffic
  // Pick one known indicator from feodo and one benign IP
  const knownC2 = feodo.indicators[0].ip;
  const matches = await matchCtiIndicators([knownC2, '8.8.8.8', 'update-system-secure.biz']);

  assert(Array.isArray(matches), 'Matches must be an array');
  const c2Hit = matches.find(m => m.indicator === knownC2);
  assert(c2Hit, `Must find hit for known C2 ${knownC2}`);
  assert(c2Hit.severity === 'CRITICAL');
  assert(c2Hit.type === 'C2_IP');

  const benignHit = matches.find(m => m.indicator === '8.8.8.8');
  assert(!benignHit, 'Benign IP 8.8.8.8 must not trigger a hit');
  console.log(`✔ Test 3 passed: matchCtiIndicators accurately flagged ${matches.length} threats.`);

  // Test 4: Update Suricata Rule Set
  const rules = await updateSuricataRules();
  assert(rules && typeof rules.ruleCount === 'number');
  assert(rules.ruleCount > 0, 'Must compile Suricata rules');
  assert(rules.filePath.endsWith('.rules'), 'Must save .rules file');
  assert('source' in rules && 'validated' in rules, 'Must report source + validated');
  // The return must be honest about which ruleset landed: a remote sync is
  // 'synced' + validated, a baseline fallback is 'fallback' + unvalidated.
  if (rules.source === 'remote') {
    assert.strictEqual(rules.status, 'synced');
    assert.strictEqual(rules.validated, true);
  } else {
    assert.strictEqual(rules.source, 'baseline');
    assert.strictEqual(rules.status, 'fallback');
    assert.strictEqual(rules.validated, false);
  }
  console.log(`✔ Test 4 passed: updateSuricataRules generated ${rules.ruleCount} active IDS rules at ${rules.filePath} (source: ${rules.source}, status: ${rules.status}).`);

  // Test 5: R34 — Suricata ruleset content validation
  const validRules = [
    '# Emerging Threats Open',
    '',
    'alert tcp $HOME_NET any -> $EXTERNAL_NET any (msg:"ET TEST Rule"; content:"evil"; sid:2000001; rev:1;)',
    'drop udp any any -> any 53 (msg:"ET TEST DNS Rule"; sid:2000002; rev:1;)',
    'var HOME_NET [10.0.0.0/8,192.168.0.0/16]',
    'alert tcp any any -> any [80,443] (msg:"ET MULTI \\',
    '  content:\\"x\\"; sid:2000003; rev:1;)'
  ].join('\n');
  assert.deepStrictEqual(validateSuricataRulesContent(validRules), [], 'Real ET-style rules, comments, var lines, and continuations must validate');
  assert.deepStrictEqual(validateSuricataRulesContent(''), [1], 'Empty content must not validate');
  assert.deepStrictEqual(validateSuricataRulesContent('hello world\n'), [1], 'Garbage must not validate');
  assert.deepStrictEqual(
    validateSuricataRulesContent('alert tcp any any -> any any (msg:"No sid here"; rev:1;)\n'),
    [1],
    'A rule without sid: must not validate'
  );
  assert.deepStrictEqual(
    validateSuricataRulesContent('alert tcp any any -> any any (msg:"Good"; sid:1; rev:1;)\nnot a rule at all\nalert tcp any any -> any any (msg:"Good"; sid:2; rev:1;)\n'),
    [2],
    'The bad line number must be reported'
  );
  console.log('✔ Test 5 passed: validateSuricataRulesContent accepts ET-style rules/var/continuations and rejects garbage, sid-less rules, and empty content with the offending line numbers.');

  // Test 6: R34 — fetchTextCapped enforces the size cap
  await new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      if (req.url === '/small') {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('alert tcp any any -> any any (msg:"T"; sid:1; rev:1;)');
        return;
      }
      if (req.url === '/big-declared') {
        res.writeHead(200, { 'Content-Type': 'text/plain', 'Content-Length': '100000' });
        res.end('x');
        return;
      }
      if (req.url === '/big-streamed') {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.write('x'.repeat(60000));
        res.end('y'.repeat(60000));
        return;
      }
      res.writeHead(404);
      res.end();
    });
    server.listen(0, '127.0.0.1', async () => {
      try {
        const base = `http://127.0.0.1:${server.address().port}`;
        const small = await fetchTextCapped(`${base}/small`, 5000, 1024);
        assert(small && small.includes('sid:1'), 'Small payload must be returned');
        assert.strictEqual(await fetchTextCapped(`${base}/big-declared`, 5000, 1024), null, 'Oversized Content-Length must be refused');
        assert.strictEqual(await fetchTextCapped(`${base}/big-streamed`, 5000, 1024), null, 'Oversized streamed body must be cut off');
        assert.strictEqual(await fetchTextCapped(`${base}/missing`, 5000, 1024), null, 'Non-2xx must return null');
        console.log('✔ Test 6 passed: fetchTextCapped returns small payloads and refuses oversized (declared and streamed) and 404 responses.');
        server.close(() => resolve());
      } catch (err) {
        server.close(() => reject(err));
      }
    });
  });

  console.log('🎉 ALL 6 CTI & FEED SYNC TESTS PASSED SUCCESSFULLY!\n');
}

runTests().catch(err => {
  console.error('❌ CTI test failed:', err);
  process.exit(1);
});
