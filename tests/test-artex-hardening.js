// ARTEX hardening regression tests (V01/V05/V07/V08/V12/V13). Text-only
// addition in the 2026-12-14 fix slice; not run there (no-execution rule).
// Run with the repo test harness / `node --test tests/test-artex-hardening.js`.
import test from 'node:test';
import assert from 'node:assert/strict';
import { validateArtexUrl, createArtexCampaign, sanitizeTerminalText, summarizeArtexFindings } from '../packages/vigilante_lib/src/engine/artex.js';
import { ROLE_PERMISSIONS } from '../packages/vigilante_lib/src/engine/authz.js';
import { compileYaraRule, scanProcessMemory, generateYaraMemoryReport } from '../packages/vigilante_lib/src/engine/yarascan.js';
import { publicChallengeTemplates } from '../packages/vigilante_lib/src/engine/kctf.js';

test('artex:run/auto are owner/admin only, never webhook/operator/viewer', () => {
  for (const role of ['webhook', 'operator', 'viewer']) {
    assert.ok(!ROLE_PERMISSIONS[role].includes('artex:run'), role);
    assert.ok(!ROLE_PERMISSIONS[role].includes('artex:auto'), role);
  }
  assert.ok(ROLE_PERMISSIONS.admin.includes('artex:run'));
  assert.ok(ROLE_PERMISSIONS.owner.includes('artex:auto'));
});

test('validateArtexUrl rejects userinfo/query/fragment and normalizes', () => {
  assert.throws(() => validateArtexUrl('https://user:pass@example.com'), /credentials/);
  assert.throws(() => validateArtexUrl('https://example.com/?token=x'), /query/);
  assert.throws(() => validateArtexUrl('https://example.com/#frag'), /query|fragment/);
  assert.equal(validateArtexUrl('https://example.com/artex/'), 'https://example.com/artex');
  assert.throws(() => validateArtexUrl('http://example.com', { hasToken: true }), /plaintext/);
});

test('createArtexCampaign rejects out-of-scope, wildcard, metadata, bad mode', async () => {
  await assert.rejects(
    createArtexCampaign({ name: 'x', target: 'evil.example.com', scope: ['example.com'] }),
    /not contained/);
  await assert.rejects(
    createArtexCampaign({ name: 'x', target: 'example.com', scope: ['*'] }), /wildcard/);
  await assert.rejects(
    createArtexCampaign({ name: 'x', target: '169.254.169.254', scope: ['169.254.169.254'] }),
    /metadata|link-local/);
  await assert.rejects(
    createArtexCampaign({ name: 'x', target: '10.0.0.5', scope: ['0.0.0.0/0'] }), /too broad/);
  await assert.rejects(
    createArtexCampaign({ name: 'x', target: 'example.com', approvalMode: 'yolo' }),
    /approvalMode/);
  await assert.rejects(
    createArtexCampaign({ name: 'x', target: 'example.com', scope: Array(65).fill('example.com') }),
    /limited to 64/);
});

test('sanitizeTerminalText strips ANSI/OSC; summary drops evidence', () => {
  assert.equal(sanitizeTerminalText('\x1b[31mred\x1b[0m\x1b]8;;http://x\x07link'), 'redlink');
  const summary = summarizeArtexFindings({
    count: 1, findings: [{ id: '1', title: 't', severity: 'high', evidence: 'secret', httpTraffic: 'raw' }]
  });
  assert.equal(summary.findings[0].evidence, undefined);
  assert.equal(summary.bySeverity.high, 1);
});

test('yarascan never reports CLEAN without scanning (V34)', async () => {
  const bad = await scanProcessMemory('../etc/passwd');
  assert.equal(bad.status, 'ERROR');
  const missing = await scanProcessMemory(999999999);
  assert.equal(missing.status, 'UNKNOWN');
  assert.equal(missing.bytesScanned, 0);
  assert.equal(generateYaraMemoryReport(missing).summary.status, 'UNKNOWN');
  assert.equal(generateYaraMemoryReport({}).summary.status, 'UNKNOWN');
  // CDE-6: zero rules applied is UNKNOWN, never CLEAN; buffer flagged.
  const zeroRules = await scanProcessMemory(1, [], { memoryBuffer: Buffer.from('hello') });
  assert.equal(zeroRules.status, 'UNKNOWN');
  assert.equal(zeroRules.rulesApplied, 0);
  assert.equal(zeroRules.memorySource, 'caller-supplied-buffer');
  assert.equal(zeroRules.pidAttribution, 'unverified');
  const rule = compileYaraRule({
    name: 'r', strings: [{ id: '$a', type: 'text', value: 'needle' }], condition: 'any of them'
  });
  const clean = await scanProcessMemory(1, [rule], { memoryBuffer: Buffer.from('hello') });
  assert.equal(clean.status, 'CLEAN');
  assert.equal(clean.bytesScanned, 5);
});

test('publicChallengeTemplates carries no flag material (R13)', () => {
  for (const tpl of publicChallengeTemplates()) {
    assert.equal(tpl.defaultFlag, undefined);
    for (const env of tpl.containerConfig?.env || []) {
      assert.ok(env.name !== 'FLAG' && env.name !== 'CTF_FLAG');
    }
  }
});
