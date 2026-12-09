import assert from 'node:assert';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import { execa } from 'execa';
import {
  generateRfc3161Timestamp,
  generateChainOfCustodyRecord,
  createEvidenceBundle,
  verifyEvidenceBundle,
  OID_SHA256,
  OID_VIGILANTE_TSA_POLICY
} from '../src/engine/evidencepack.js';

// TSA signing fails closed without a provisioned key; configure one for
// this test process (the standalone verify_bundle.js child inherits it).
process.env.VIGILANTE_TSA_KEY = 'test-tsa-key';

async function runTests() {
  console.log('🧪 Testing RFC 3161 Court-Admissible Evidence Bundle Exporter...');

  const tempBase = path.join(os.tmpdir(), `vigilante-bundle-test-${Date.now()}`);
  await fs.mkdir(tempBase, { recursive: true });

  // Test 1: generateRfc3161Timestamp
  const sampleHash = crypto.createHash('sha256').update('evidence payload test').digest('hex');
  const tst = generateRfc3161Timestamp(sampleHash);
  assert.strictEqual(tst.status, 0);
  assert.strictEqual(tst.tstInfo.version, 1);
  assert.strictEqual(tst.tstInfo.policy, OID_VIGILANTE_TSA_POLICY);
  assert.strictEqual(tst.tstInfo.messageImprint.hashAlgorithm, OID_SHA256);
  assert.strictEqual(tst.tstInfo.messageImprint.hashedMessage, sampleHash);
  // R46: the token is an HMAC-signed time-stamp, not an RFC 3161 TST —
  // the PEM label must say so (the old label claimed RFC 3161).
  assert.ok(tst.pemFormatted.includes('BEGIN VIGILANTE HMAC TIME-STAMP TOKEN'), 'PEM label must name the HMAC token, not RFC 3161');
  assert.ok(!tst.pemFormatted.includes('RFC3161'), 'PEM must not claim an RFC 3161 token');
  console.log('✔ Test 1 passed: generateRfc3161Timestamp created HMAC time-stamp token and PEM wrapper (not RFC 3161).');

  // Test 2: generateChainOfCustodyRecord
  const coc = generateChainOfCustodyRecord({
    caseNumber: 'CASE-2026-US-001',
    investigatorName: 'Forensic Agent Carter',
    jurisdiction: 'Federal Cyber Crimes Taskforce'
  });
  assert.strictEqual(coc.standard, 'ISO/IEC 27037:2012');
  assert.strictEqual(coc.caseNumber, 'CASE-2026-US-001');
  assert.strictEqual(coc.investigator.name, 'Forensic Agent Carter');
  // R46: hardwareUUID must be derived from the evidence content hash,
  // not MD5(seizureTime). Same evidence hash + same time => same UUID;
  // different evidence hash => different UUID; no evidence hash =>
  // a random UUID (never MD5 of the timestamp).
  const uuidRe = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
  const evidenceHash = crypto.createHash('sha256').update('bundle content').digest('hex');
  const cocA = generateChainOfCustodyRecord({ caseNumber: 'CASE-X', timestamp: '2026-12-03T00:00:00.000Z', evidenceHash });
  const cocB = generateChainOfCustodyRecord({ caseNumber: 'CASE-X', timestamp: '2026-12-03T00:00:00.000Z', evidenceHash });
  assert.ok(uuidRe.test(cocA.hardwareUUID), `hardwareUUID must be UUID-formatted, got ${cocA.hardwareUUID}`);
  assert.strictEqual(cocA.hardwareUUID, cocB.hardwareUUID, 'Same evidence hash + time must derive the same hardwareUUID');
  const cocC = generateChainOfCustodyRecord({ caseNumber: 'CASE-X', timestamp: '2026-12-03T00:00:00.000Z', evidenceHash: crypto.createHash('sha256').update('different content').digest('hex') });
  assert.notStrictEqual(cocA.hardwareUUID, cocC.hardwareUUID, 'Different evidence hash must derive a different hardwareUUID');
  const md5OfTime = crypto.createHash('md5').update('2026-12-03T00:00:00.000Z').digest('hex');
  assert.notStrictEqual(cocA.hardwareUUID.replace(/-/g, ''), md5OfTime, 'hardwareUUID must never be MD5(seizureTime)');
  const cocRandom = generateChainOfCustodyRecord({ caseNumber: 'CASE-X', timestamp: '2026-12-03T00:00:00.000Z' });
  assert.ok(uuidRe.test(cocRandom.hardwareUUID), 'Without an evidence hash the hardwareUUID must be a random UUID');
  console.log('✔ Test 2 passed: generateChainOfCustodyRecord synthesized ISO/IEC 27037 chain-of-custody with evidence-derived hardwareUUID.');

  // Test 3: createEvidenceBundle
  const mockEvidence = [
    { filename: 'memdump.raw', content: Buffer.from([0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00]), type: 'MEMORY_DUMP' },
    { filename: 'traffic.pcap', content: 'PCAP_HEADER_DUMMY_DATA_STREAM', type: 'PACKET_CAPTURE' },
    { filename: 'audit_events.jsonl', content: '{"timestamp": "2026-09-28", "event": "root_shell"}\n', type: 'AUDIT_LOG' }
  ];

  const bundle = await createEvidenceBundle(
    { caseNumber: 'CASE-2026-US-001', title: 'Kubernetes Cluster Zero-Day Exploit' },
    mockEvidence,
    { outputDir: tempBase }
  );

  assert.ok(bundle.bundleDir);
  assert.strictEqual(bundle.itemCount, 3);
  assert.ok(bundle.manifestPath);
  assert.ok(bundle.verifyBashPath);
  assert.ok(bundle.verifyNodePath);
  console.log(`✔ Test 3 passed: createEvidenceBundle packaged 3 items into bundle [${bundle.bundleId}].`);

  // Test 4: verifyEvidenceBundle (Pristine)
  const verification = await verifyEvidenceBundle(bundle.bundleDir);
  assert.strictEqual(verification.valid, true);
  assert.strictEqual(verification.totalItems, 3);
  assert.strictEqual(verification.failures.length, 0);
  console.log('✔ Test 4 passed: verifyEvidenceBundle confirmed pristine cryptographic integrity.');

  // Test 5: Standalone External Verification Script Execution
  // Run `node verify_bundle.js` directly inside the bundle folder (proves court auditor can verify without Vigilante)
  const { stdout, exitCode } = await execa('node', ['verify_bundle.js'], { cwd: bundle.bundleDir });
  assert.strictEqual(exitCode, 0);
  assert.ok(stdout.includes('[✔ SUCCESS] All evidence items verified with 100% cryptographic integrity.'));
  console.log('✔ Test 5 passed: Standalone verify_bundle.js passed external court-admissibility verification.');

  // Test 6: Tamper Detection
  const tamperedFile = path.join(bundle.bundleDir, 'traffic.pcap');
  await fs.appendFile(tamperedFile, 'CORRUPTED_BYTES');
  const tamperedVerification = await verifyEvidenceBundle(bundle.bundleDir);
  assert.strictEqual(tamperedVerification.valid, false);
  assert.ok(tamperedVerification.failures.some(f => f.includes('Hash mismatch on traffic.pcap')));
  console.log('✔ Test 6 passed: verifyEvidenceBundle caught file tampering immediately.');

  // Cleanup
  await fs.rm(tempBase, { recursive: true, force: true });

  console.log('🎉 All RFC 3161 Court-Admissible Evidence Bundle Exporter tests passed successfully!');
}

runTests().catch(err => {
  console.error('❌ Evidence Pack tests failed:', err);
  process.exit(1);
});
