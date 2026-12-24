import assert from 'node:assert';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {
  initAuditLedger,
  appendLedgerEntry,
  getLedgerEntries,
  buildMerkleRoot,
  generateInclusionProof,
  verifyInclusionProof,
  verifyLedgerIntegrity,
  exportLegalChainOfCustody,
  getLedgerWriteChainCount,
  hashData,
  GENESIS_PREV_HASH
} from '../src/engine/ledger.js';

// Ledger signing fails closed without a provisioned secret; configure one
// for this test process.
process.env.VIGILANTE_LEDGER_SECRET = 'test-ledger-secret';

async function runTests() {
  console.log('🧪 Testing Cryptographic Merkle Ledger & Legal Chain-of-Custody...');

  const tempDir = path.join(os.tmpdir(), `vigilante-ledger-test-${Date.now()}`);

  try {
    // Test 1: Initialize Ledger
    const meta = await initAuditLedger(tempDir);
    assert.strictEqual(meta.entryCount, 0);
    assert.strictEqual(meta.lastHash, GENESIS_PREV_HASH);
    console.log('✔ Test 1 passed: initAuditLedger initialized directory and genesis metadata.');

    // Test 2: Append Entries & Validate Hash Chaining
    const entry1 = await appendLedgerEntry('INCIDENT_TRIGGER', {
      incidentId: 'IR-2026-001',
      rule: 'Terminal shell in container',
      pod: 'payment-svc-11a'
    }, { role: 'FalcoSensor', id: 'sensor:ebpf-01' }, { ledgerDir: tempDir });

    assert.strictEqual(entry1.index, 0);
    assert.strictEqual(entry1.prevHash, GENESIS_PREV_HASH);
    assert.ok(entry1.entryHash.length === 64, 'Entry hash must be 64-char SHA256 hex');
    assert.ok(entry1.signature.length === 64, 'Signature must be HMAC hex');

    const entry2 = await appendLedgerEntry('SOAR_CONTAINMENT', {
      incidentId: 'IR-2026-001',
      action: 'isolatePod',
      target: 'payment-svc-11a'
    }, { role: 'IncidentCommander', id: 'agent:commander-ai' }, { ledgerDir: tempDir });

    assert.strictEqual(entry2.index, 1);
    assert.strictEqual(entry2.prevHash, entry1.entryHash, 'entry2.prevHash must equal entry1.entryHash');

    const entry3 = await appendLedgerEntry('EVIDENCE_MEMDUMP', {
      incidentId: 'IR-2026-001',
      memorySha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
    }, { role: 'ForensicsSpecialist', id: 'agent:forensics-ai' }, { ledgerDir: tempDir });

    assert.strictEqual(entry3.index, 2);
    assert.strictEqual(entry3.prevHash, entry2.entryHash);

    const entry4 = await appendLedgerEntry('WAR_ROOM_VERDICT', {
      incidentId: 'IR-2026-001',
      verdict: 'TRUE_POSITIVE_MALWARE',
      consensusScore: 92
    }, { role: 'ConsensusBoard', id: 'agent:consortium' }, { ledgerDir: tempDir });

    assert.strictEqual(entry4.index, 3);
    assert.strictEqual(entry4.prevHash, entry3.entryHash);

    const allEntries = await getLedgerEntries(tempDir);
    assert.strictEqual(allEntries.length, 4);
    console.log('✔ Test 2 passed: appendLedgerEntry strictly chained SHA-256 hashes across 4 sequential entries.');

    // Test 3: Merkle Tree Construction (Even and Odd leaves)
    const { root: root4, leafCount: leafCount4 } = buildMerkleRoot(allEntries);
    assert.strictEqual(leafCount4, 4);
    assert.ok(root4 && root4.length === 64, 'Merkle root must be valid SHA256 hex');

    // Test odd leaves (first 3 entries)
    const { root: root3, leafCount: leafCount3 } = buildMerkleRoot(allEntries.slice(0, 3));
    assert.strictEqual(leafCount3, 3);
    assert.ok(root3 && root3.length === 64, 'Merkle root for odd leaves must compute');
    console.log(`✔ Test 3 passed: buildMerkleRoot computed Merkle root for even and odd leaf counts (Root: ${root4.slice(0, 16)}...).`);

    // Test 4: Merkle Inclusion Proof Generation & Verification
    for (let i = 0; i < allEntries.length; i++) {
      const proofObj = generateInclusionProof(i, allEntries);
      assert.strictEqual(proofObj.entryIndex, i);
      assert.strictEqual(proofObj.root, root4);
      assert.ok(Array.isArray(proofObj.proof));

      const isValid = verifyInclusionProof(proofObj.entryHash, proofObj.proof, root4);
      assert.strictEqual(isValid, true, `Inclusion proof for entry ${i} must verify against root`);
    }

    // Negative verification test
    const fakeHash = 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff';
    const proof0 = generateInclusionProof(0, allEntries);
    assert.strictEqual(verifyInclusionProof(fakeHash, proof0.proof, root4), false, 'Tampered hash must fail inclusion verification');
    console.log('✔ Test 4 passed: Merkle inclusion proofs verified authentic membership and rejected forged hashes.');

    // Test 5: Whole Ledger Integrity Verification
    const integrityResult = await verifyLedgerIntegrity(tempDir);
    assert.strictEqual(integrityResult.valid, true);
    assert.strictEqual(integrityResult.count, 4);
    assert.strictEqual(integrityResult.merkleRoot, root4);
    console.log('✔ Test 5 passed: verifyLedgerIntegrity verified pristine hash chain, content hashes, and signatures.');

    // Test 6: Tamper Detection
    const ledgerFile = path.join(tempDir, 'ledger.jsonl');
    const rawContent = await fs.readFile(ledgerFile, 'utf8');
    const lines = rawContent.trim().split('\n');

    // Tamper with second entry payload
    const tamperedEntry = JSON.parse(lines[1]);
    tamperedEntry.payload.action = 'unauthorizedBypass';
    lines[1] = JSON.stringify(tamperedEntry);
    await fs.writeFile(ledgerFile, lines.join('\n') + '\n', 'utf8');

    const tamperedResult = await verifyLedgerIntegrity(tempDir);
    assert.strictEqual(tamperedResult.valid, false, 'Tampered ledger must fail integrity check');
    assert.strictEqual(tamperedResult.corruptedIndex, 1, 'Corrupted index must point to altered entry');
    console.log(`✔ Test 6 passed: Tamper detection identified modified entry: "${tamperedResult.issue}".`);

    // Restore pristine content for affidavit test
    lines[1] = JSON.stringify(allEntries[1]);
    await fs.writeFile(ledgerFile, lines.join('\n') + '\n', 'utf8');

    // Test 7: Legal Chain of Custody Report Generation
    const affidavit = await exportLegalChainOfCustody('IR-2026-001', tempDir);
    assert.strictEqual(affidavit.incidentId, 'IR-2026-001');
    assert.ok(affidavit.markdown.includes('LEGAL CHAIN-OF-CUSTODY AUDIT AFFIDAVIT'));
    assert.ok(affidavit.markdown.includes(root4));
    assert.strictEqual(affidavit.entries.length, 4);
    console.log('✔ Test 7 passed: exportLegalChainOfCustody generated court-admissible legal affidavit.');

    // Test 8 (A-3): no-match export is an empty, uncertified report —
    // never the whole ledger dressed as this incident's affidavit.
    const noMatch = await exportLegalChainOfCustody('IR-DOES-NOT-EXIST', tempDir);
    assert.strictEqual(noMatch.entries.length, 0, 'No-match export must contain zero entries, not all entries');
    assert.strictEqual(noMatch.merkleRoot, null);
    assert.strictEqual(noMatch.certified, false);
    assert.ok(noMatch.markdown.includes('NOT CERTIFIED'));
    assert.ok(!noMatch.markdown.includes('No records have been altered'), 'No-match export must not assert the affidavit claim');
    console.log('✔ Test 8 passed: no-match chain-of-custody export is empty and uncertified (A-3).');

    // Test 9 (A-3): signer role/keyId are hash-bound in new entries.
    // Rewriting Participant -> IncidentCommander must break verification
    // and the export must refuse certification.
    const roleDir = path.join(os.tmpdir(), `vigilante-ledger-role-${Date.now()}`);
    try {
      const e = await appendLedgerEntry('VERDICT', { incidentId: 'IR-ROLE-1' },
        { role: 'Participant', id: 'user:bob', keyId: 'key-1' }, { ledgerDir: roleDir });
      assert.strictEqual(e.hashVersion, 2, 'New entries must carry hashVersion 2');
      const roleFile = path.join(roleDir, 'ledger.jsonl');
      const stored = JSON.parse((await fs.readFile(roleFile, 'utf8')).trim());
      stored.signer.role = 'IncidentCommander';
      stored.signer.keyId = 'key-admin';
      await fs.writeFile(roleFile, JSON.stringify(stored) + '\n', 'utf8');
      const roleTampered = await verifyLedgerIntegrity(roleDir);
      assert.strictEqual(roleTampered.valid, false, 'Role/keyId rewrite must break verification');
      const roleExport = await exportLegalChainOfCustody('IR-ROLE-1', roleDir);
      assert.strictEqual(roleExport.certified, false, 'Export over a role-tampered ledger must not certify');
      assert.ok(roleExport.markdown.includes('NOT CERTIFIED'));
      assert.ok(!roleExport.markdown.includes('AUDIT AFFIDAVIT'), 'Tampered export must not be titled an affidavit');
    } finally {
      await fs.rm(roleDir, { recursive: true, force: true }).catch(() => {});
    }
    console.log('✔ Test 9 passed: signer role/keyId rewrite breaks verification and blocks certification (A-3).');

    // Test 10 (A-3): missing and empty ledgers are not "valid".
    const missing = await verifyLedgerIntegrity(path.join(os.tmpdir(), `vigilante-ledger-missing-${Date.now()}`));
    assert.strictEqual(missing.valid, false, 'Missing ledger must not verify valid');
    assert.strictEqual(missing.status, 'no_ledger');
    assert.strictEqual(missing.count, 0);
    const emptyDir = path.join(os.tmpdir(), `vigilante-ledger-empty-${Date.now()}`);
    try {
      await initAuditLedger(emptyDir);
      const empty = await verifyLedgerIntegrity(emptyDir);
      assert.strictEqual(empty.valid, false, 'Empty ledger must not verify valid');
      assert.strictEqual(empty.status, 'empty');
      const emptyExport = await exportLegalChainOfCustody('IR-2026-001', emptyDir);
      assert.strictEqual(emptyExport.certified, false);
      assert.strictEqual(emptyExport.entries.length, 0);
    } finally {
      await fs.rm(emptyDir, { recursive: true, force: true }).catch(() => {});
    }
    console.log('✔ Test 10 passed: missing/empty ledgers are distinguished from valid (A-3).');

    // Test 11 (A-3 migration): a legacy v1 entry (signer.id-only hash, no
    // hashVersion) still verifies but is flagged legacy, and an export
    // resting on it is not certified (role not hash-bound). A v2 entry
    // appended after it chains and verifies in the same ledger.
    const legacyDir = path.join(os.tmpdir(), `vigilante-ledger-legacy-${Date.now()}`);
    try {
      await fs.mkdir(legacyDir, { recursive: true });
      const legacyPayload = { incidentId: 'IR-LEGACY-1', note: 'pre-migration' };
      const legacyEntry = {
        index: 0,
        timestamp: new Date().toISOString(),
        entryType: 'VERDICT',
        payload: legacyPayload,
        signer: { id: 'user:carol', role: 'Participant', keyId: 'key-legacy' },
        prevHash: GENESIS_PREV_HASH
      };
      legacyEntry.entryHash = hashData({
        index: legacyEntry.index,
        timestamp: legacyEntry.timestamp,
        entryType: legacyEntry.entryType,
        payloadHash: hashData(legacyPayload),
        prevHash: GENESIS_PREV_HASH,
        signerId: 'user:carol'
      });
      legacyEntry.signature = crypto.createHmac('sha256', process.env.VIGILANTE_LEDGER_SECRET)
        .update(legacyEntry.entryHash).digest('hex');
      await fs.writeFile(path.join(legacyDir, 'ledger.jsonl'), JSON.stringify(legacyEntry) + '\n', 'utf8');

      const legacyVerify = await verifyLedgerIntegrity(legacyDir);
      assert.strictEqual(legacyVerify.valid, true, 'Legacy ledger must still verify (not bricked)');
      assert.deepStrictEqual(legacyVerify.legacyEntries, [0], 'Legacy entry must be flagged');
      assert.strictEqual(legacyVerify.legacyEntryCount, 1);

      const legacyExport = await exportLegalChainOfCustody('IR-LEGACY-1', legacyDir);
      assert.strictEqual(legacyExport.certified, false, 'Legacy-backed export must not certify the signer role');
      assert.ok(legacyExport.markdown.includes('legacy'), 'Legacy export must annotate the unbound role');

      const appended = await appendLedgerEntry('VERDICT', { incidentId: 'IR-LEGACY-1', note: 'post-migration' },
        { role: 'IncidentCommander', id: 'agent:commander-ai' }, { ledgerDir: legacyDir });
      assert.strictEqual(appended.index, 1);
      assert.strictEqual(appended.prevHash, legacyEntry.entryHash);
      const mixed = await verifyLedgerIntegrity(legacyDir);
      assert.strictEqual(mixed.valid, true, 'Mixed v1+v2 chain must verify');
      assert.deepStrictEqual(mixed.legacyEntries, [0]);
    } finally {
      await fs.rm(legacyDir, { recursive: true, force: true }).catch(() => {});
    }
    console.log('✔ Test 11 passed: legacy v1 entries verify flagged, mixed chain works, legacy export uncertified (A-3).');

    // Test 12 (A-13): concurrent appends serialize — no forked chain.
    const raceDir = path.join(os.tmpdir(), `vigilante-ledger-race-${Date.now()}`);
    try {
      const appended = await Promise.all(
        Array.from({ length: 12 }, (_, i) =>
          appendLedgerEntry('CONCURRENT', { incidentId: 'IR-RACE', seq: i },
            { role: 'Participant', id: `user:${i}` }, { ledgerDir: raceDir }))
      );
      const indices = appended.map(e => e.index).sort((a, b) => a - b);
      assert.deepStrictEqual(indices, Array.from({ length: 12 }, (_, i) => i),
        'Concurrent appends must get unique sequential indices');
      const raceVerify = await verifyLedgerIntegrity(raceDir);
      assert.strictEqual(raceVerify.valid, true, `Concurrently appended chain must verify: ${raceVerify.issue || ''}`);
      assert.strictEqual(raceVerify.count, 12);
      assert.strictEqual(getLedgerWriteChainCount(), 0, 'Ledger write chains must drain after appends settle');
    } finally {
      await fs.rm(raceDir, { recursive: true, force: true }).catch(() => {});
    }
    console.log('✔ Test 12 passed: concurrent appends serialize without forking the chain (A-13).');

    // Test 13 (A-13): torn final line is flagged, does not brick verify
    // or append, and append recovers by truncating the fragment.
    const tornDir = path.join(os.tmpdir(), `vigilante-ledger-torn-${Date.now()}`);
    try {
      await appendLedgerEntry('VERDICT', { incidentId: 'IR-TORN-1' }, {}, { ledgerDir: tornDir });
      await fs.appendFile(path.join(tornDir, 'ledger.jsonl'), '{"index":1,"timestamp":"2026-12-24T00:0', 'utf8');
      const tornVerify = await verifyLedgerIntegrity(tornDir);
      assert.strictEqual(tornVerify.tornTail, true, 'Torn tail must be flagged explicitly');
      assert.strictEqual(tornVerify.status, 'torn_tail');
      assert.strictEqual(tornVerify.valid, false, 'Torn ledger must not certify as valid');
      assert.strictEqual(tornVerify.count, 1, 'Complete entries still counted');
      assert.strictEqual((await getLedgerEntries(tornDir)).length, 1, 'getLedgerEntries must not throw on torn tail');
      const tornExport = await exportLegalChainOfCustody('IR-TORN-1', tornDir);
      assert.strictEqual(tornExport.certified, false, 'Torn ledger export must not certify');

      const recovered = await appendLedgerEntry('VERDICT', { incidentId: 'IR-TORN-1', note: 'after crash' }, {}, { ledgerDir: tornDir });
      assert.strictEqual(recovered.index, 1);
      assert.strictEqual(recovered.recoveredTornTail, true, 'Append must report torn-tail recovery');
      const healed = await verifyLedgerIntegrity(tornDir);
      assert.strictEqual(healed.valid, true, 'Ledger must verify after torn-tail recovery append');
      assert.strictEqual(healed.count, 2);
    } finally {
      await fs.rm(tornDir, { recursive: true, force: true }).catch(() => {});
    }
    console.log('✔ Test 13 passed: torn final line flagged, append recovers, chain heals (A-13).');

    console.log('🎉 ALL 13 CRYPTOGRAPHIC MERKLE LEDGER TESTS PASSED SUCCESSFULLY!\n');
  } finally {
    await fs.rm(tempDir, { recursive: true, force: true }).catch(() => {});
  }
}

runTests().catch(err => {
  console.error('❌ Merkle Ledger test failed:', err);
  process.exit(1);
});
