import assert from 'node:assert';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { getVigilanteCtiDir } from '../src/engine/config.js';
import {
  syncFeodoTrackerC2,
  syncUrlhausThreats,
  matchCtiIndicators,
  updateSuricataRules,
  getSuricataRulesStatus,
  validateSuricataRulesContent,
  fetchTextCapped,
  verifyRulesSha256,
  sanitizeCachedIps,
  sanitizeCachedUrls,
  readBoundedJsonCache,
  MAX_CTI_CACHE_ITEMS
} from '../src/engine/cti.js';

async function runTests() {
  console.log('🧪 Testing Cyber Threat Intelligence (CTI) & Feed Sync...');

  // Test 1: Feodo Tracker C2 Sync
  const feodo = await syncFeodoTrackerC2();
  assert(feodo && typeof feodo.count === 'number');
  assert(Array.isArray(feodo.indicators) && feodo.indicators.length > 0);
  // FG-14: source is honest — sample fallback must not claim the feed.
  assert(feodo.feed === 'abuse.ch Feodo Tracker');
  assert(feodo.synthetic === (feodo.dataSource === 'sample'));
  if (feodo.synthetic) assert(feodo.source.includes('sample'));
  else assert(feodo.source === 'abuse.ch Feodo Tracker');
  console.log(`✔ Test 1 passed: syncFeodoTrackerC2 synced ${feodo.count} C2 indicators.`);

  // Test 2: URLhaus Malicious URLs Sync
  const urlhaus = await syncUrlhausThreats();
  assert(urlhaus && typeof urlhaus.count === 'number');
  assert(Array.isArray(urlhaus.indicators) && urlhaus.indicators.length > 0);
  assert(urlhaus.feed === 'abuse.ch URLhaus');
  assert(urlhaus.synthetic === (urlhaus.dataSource === 'sample'));
  if (urlhaus.synthetic) assert(urlhaus.source.includes('sample'));
  else assert(urlhaus.source === 'abuse.ch URLhaus');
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
  // FG-14: a sample-derived hit is flagged, never presented as feed data.
  assert.strictEqual(c2Hit.synthetic, feodo.synthetic);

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
  } else if (rules.source === 'last-good') {
    // FG-13: failed download kept the previous validated ruleset.
    assert.strictEqual(rules.status, 'fallback');
    assert.strictEqual(rules.keptLastGood, true);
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
    '# var lines are restricted unpinned (FG-13), see below',
    'alert tcp any any -> any [80,443] (msg:"ET MULTI \\',
    '  content:\\"x\\"; sid:2000003; rev:1;)'
  ].join('\n');
  assert.deepStrictEqual(validateSuricataRulesContent(validRules), [], 'Real ET-style rules, comments, and continuations must validate');
  // FG-13: pass/var are rejected in an unpinned ruleset, allowed pinned.
  assert.deepStrictEqual(
    validateSuricataRulesContent('pass tcp any any -> any any (msg:"w"; sid:9; rev:1;)\n'), [1],
    'Unpinned pass rule must not validate');
  assert.deepStrictEqual(
    validateSuricataRulesContent('var HOME_NET [0.0.0.0/0]\n'), [1],
    'Unpinned var definition must not validate');
  assert.deepStrictEqual(
    validateSuricataRulesContent('var HOME_NET [10.0.0.0/8]\n', { allowPassAndVar: true }), [],
    'Pinned-vetted var definition validates');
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

  // Test 7: R34 residual — pinned ET rules SHA-256 verification (pure)
  const rulesText = 'alert tcp any any -> any any (msg:"T"; sid:1; rev:1;)\n';
  const goodPin = crypto.createHash('sha256').update(rulesText).digest('hex');
  const match = verifyRulesSha256(rulesText, goodPin);
  assert.strictEqual(match.configured, true);
  assert.strictEqual(match.validFormat, true);
  assert.strictEqual(match.matched, true);
  assert.strictEqual(match.sha256, goodPin);
  assert.strictEqual(match.error, null);
  assert.strictEqual(verifyRulesSha256(rulesText, goodPin.toUpperCase()).matched, true, 'Uppercase pin must match');
  const mismatch = verifyRulesSha256(rulesText, '0'.repeat(64));
  assert.strictEqual(mismatch.matched, false, 'Wrong pin must not match');
  assert(mismatch.error && mismatch.error.includes('does not match'));
  for (const badPin of ['not-a-hash', 'abc123', 'g'.repeat(64), goodPin.slice(1)]) {
    const malformed = verifyRulesSha256(rulesText, badPin);
    assert.strictEqual(malformed.configured, true);
    assert.strictEqual(malformed.validFormat, false, `Malformed pin ${badPin} must be flagged`);
    assert.strictEqual(malformed.matched, false, 'Malformed pin must fail closed');
    assert.strictEqual(malformed.expectedSha256, null, 'Malformed pin must not be echoed as expected hash');
  }
  const unpinned = verifyRulesSha256(rulesText, undefined);
  assert.strictEqual(unpinned.configured, false);
  assert.strictEqual(unpinned.matched, null);
  assert.strictEqual(unpinned.sha256, goodPin);
  console.log('✔ Test 7 passed: verifyRulesSha256 matches a correct pin (any case), rejects mismatch and malformed pins fail-closed, and reports unconfigured when no pin is set.');

  // Test 8: R34 residual — malformed pin fails closed to baseline, with provenance
  const pinned = await updateSuricataRules({ expectedSha256: 'not-a-hash' });
  // FG-13: baseline, or last-good if a validated remote ruleset exists.
  assert(['baseline', 'last-good'].includes(pinned.source),
    'Malformed pin must never land remote rules');
  assert.strictEqual(pinned.status, 'fallback');
  assert.strictEqual(pinned.validated, false);
  assert.strictEqual(pinned.pinConfigured, true);
  assert.strictEqual(pinned.pinMatched, false);
  assert(pinned.error && pinned.error.includes('malformed'), 'Error field must explain the pin failure');
  const provenance = JSON.parse(await fs.readFile(pinned.provenanceFile, 'utf8'));
  assert.strictEqual(provenance.source, pinned.source);
  assert.strictEqual(provenance.sourceUrl, null);
  assert.strictEqual(provenance.attemptedSourceUrl, null, 'Malformed pin must fail before any download attempt');
  assert.strictEqual(provenance.sha256, pinned.sha256);
  assert.strictEqual(provenance.bytes, pinned.sizeBytes);
  assert.strictEqual(provenance.pinConfigured, true);
  assert.strictEqual(provenance.pinMatched, false);
  assert.strictEqual(provenance.expectedSha256, null);
  console.log('✔ Test 8 passed: malformed ET pin falls back to baseline before downloading, reports pinConfigured/pinMatched/error, and writes a provenance sidecar.');

  // Test 9: R34 residual — cache sanitizers and bounded cache reads
  assert.deepStrictEqual(
    sanitizeCachedIps(['1.2.3.4', 'not-an-ip', 42, null, '1.2.3.4', ' 5.6.7.8 ', '999.1.1.1']),
    ['1.2.3.4', '5.6.7.8'],
    'Only deduped real IPs survive cache sanitization'
  );
  assert.deepStrictEqual(sanitizeCachedIps('1.2.3.4'), [], 'Non-array IP cache yields []');
  assert.deepStrictEqual(sanitizeCachedIps(null), [], 'Missing IP cache yields []');
  const manyIps = Array.from({ length: MAX_CTI_CACHE_ITEMS + 5 }, (_, i) => `10.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}`);
  assert.strictEqual(sanitizeCachedIps(manyIps).length, MAX_CTI_CACHE_ITEMS, 'IP cache is item-capped');
  assert.deepStrictEqual(
    sanitizeCachedUrls(['http://evil.example/x', 'https://evil.example/y', 'javascript:alert(1)', 'ftp://evil.example/z', 'not a url', 42, 'http://evil.example/x']),
    ['http://evil.example/x', 'https://evil.example/y'],
    'Only deduped http(s) URLs survive cache sanitization'
  );
  assert.deepStrictEqual(sanitizeCachedUrls({ url: 'http://evil.example/x' }), [], 'Non-array URL cache yields []');

  const cacheDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-cti-cache-'));
  try {
    const cacheFile = path.join(cacheDir, 'feodo_ips.json');
    await fs.writeFile(cacheFile, JSON.stringify(['1.2.3.4']), 'utf8');
    assert.deepStrictEqual(await readBoundedJsonCache(cacheFile, { maxBytes: 1024 }), ['1.2.3.4'], 'Fresh bounded cache is read');
    assert.strictEqual(await readBoundedJsonCache(cacheFile, { maxBytes: 4 }), null, 'Oversized cache file is ignored, not parsed');
    const stale = new Date(Date.now() - 13 * 60 * 60 * 1000);
    await fs.utimes(cacheFile, stale, stale);
    assert.strictEqual(await readBoundedJsonCache(cacheFile, { maxBytes: 1024 }), null, 'Stale cache (past TTL) is ignored');
    await fs.writeFile(cacheFile, '{corrupt', 'utf8');
    assert.strictEqual(await readBoundedJsonCache(cacheFile, { maxBytes: 1024 }), null, 'Corrupt cache is ignored');
    assert.strictEqual(await readBoundedJsonCache(path.join(cacheDir, 'missing.json'), { maxBytes: 1024 }), null, 'Missing cache is ignored');
  } finally {
    await fs.rm(cacheDir, { recursive: true, force: true });
  }
  console.log('✔ Test 9 passed: cache sanitizers keep only deduped IPs/http(s) URLs under the item cap, and bounded cache reads ignore oversized, stale, corrupt, and missing files.');

  // Test 10: #86 affordance — ruleset SHA-256 surfacing for operator pinning
  {
    const ctiDir = getVigilanteCtiDir();
    const rulesFile = path.join(ctiDir, 'suricata-et-open.rules');
    const provenanceFile = `${rulesFile}.provenance.json`;
    const moved = [];
    for (const f of [rulesFile, provenanceFile]) {
      try {
        await fs.rename(f, `${f}.test10-bak`);
        moved.push(f);
      } catch { /* absent is fine — that is the case under test */ }
    }
    try {
      const absent = await getSuricataRulesStatus();
      assert.strictEqual(absent.present, false, 'No ruleset downloaded yet must report present:false');
      assert.strictEqual(absent.sha256, null, 'Absent ruleset hash must be null, never fabricated');
      assert.strictEqual(absent.remoteSha256, null);
      assert.strictEqual(absent.pinEnvVar, 'VIGILANTE_ET_RULES_SHA256');

      // Known content: status hash must be the hash of exactly these bytes.
      const known = 'alert tcp any any -> any any (msg:"KNOWN"; sid:424242; rev:1;)\n';
      const knownSha = crypto.createHash('sha256').update(known).digest('hex');
      const knownRemoteSha = crypto.createHash('sha256').update('remote-bytes').digest('hex');
      await fs.mkdir(ctiDir, { recursive: true });
      await fs.writeFile(rulesFile, known, 'utf8');
      await fs.writeFile(provenanceFile, JSON.stringify({
        source: 'remote', status: 'synced', validated: true,
        sha256: knownSha, remoteSha256: knownRemoteSha,
        expectedSha256: null, pinConfigured: false, pinMatched: null,
        fetchedAt: '2026-12-24T00:00:00.000Z', writtenAt: '2026-12-24T00:00:01.000Z',
        error: null
      }), 'utf8');
      const knownStatus = await getSuricataRulesStatus();
      assert.strictEqual(knownStatus.present, true);
      assert.strictEqual(knownStatus.sha256, knownSha, 'Status must surface the exact on-disk hash to pin');
      assert.strictEqual(knownStatus.remoteSha256, knownRemoteSha);
      assert.strictEqual(knownStatus.hashMatchesProvenance, true);
      assert.strictEqual(knownStatus.source, 'remote');

      // Tampered bytes: hash follows the file, mismatch is reported.
      const tampered = `${known}alert tcp any any -> any any (msg:"EXTRA"; sid:424243; rev:1;)\n`;
      await fs.writeFile(rulesFile, tampered, 'utf8');
      const tamperedStatus = await getSuricataRulesStatus();
      assert.strictEqual(tamperedStatus.sha256,
        crypto.createHash('sha256').update(tampered).digest('hex'));
      assert.strictEqual(tamperedStatus.hashMatchesProvenance, false,
        'Bytes that no longer match provenance must be flagged, not trusted');
    } finally {
      // Restore whatever Test 4/8 left behind.
      for (const f of [rulesFile, provenanceFile]) {
        await fs.rm(f, { force: true }).catch(() => {});
      }
      for (const f of moved) {
        await fs.rename(`${f}.test10-bak`, f).catch(() => {});
      }
    }

    // Update result shape: a well-formed but wrong pin surfaces the pin
    // in force and either the downloaded hash (network reachable) or an
    // honest null (download failed) — never the on-disk hash dressed up
    // as the remote one.
    const wrongPin = '0'.repeat(64);
    const refused = await updateSuricataRules({ expectedSha256: wrongPin });
    assert.strictEqual(refused.expectedSha256, wrongPin);
    assert.strictEqual(refused.pinConfigured, true);
    assert.ok(refused.remoteSha256 === null || /^[0-9a-f]{64}$/.test(refused.remoteSha256),
      'remoteSha256 must be a real download hash or null');
    if (refused.remoteSha256 !== null) {
      assert.notStrictEqual(refused.remoteSha256, wrongPin);
      assert.strictEqual(refused.pinMatched, false, 'Wrong pin must not match a real download');
      assert.notStrictEqual(refused.sha256, refused.remoteSha256,
        'Refused remote ruleset must not be what landed on disk');
    }
    const after = await getSuricataRulesStatus();
    assert.strictEqual(after.present, true);
    assert.strictEqual(after.sha256, refused.sha256,
      'Status hash must agree with the update result on-disk hash');
    assert.strictEqual(after.remoteSha256, refused.remoteSha256);
    console.log('✔ Test 10 passed: getSuricataRulesStatus surfaces exact on-disk/remote hashes for pinning, honest nulls when absent, flags tampered bytes; update result carries remoteSha256/expectedSha256.');
  }

  console.log('🎉 ALL 10 CTI & FEED SYNC TESTS PASSED SUCCESSFULLY!\n');
}

runTests().catch(err => {
  console.error('❌ CTI test failed:', err);
  process.exit(1);
});
