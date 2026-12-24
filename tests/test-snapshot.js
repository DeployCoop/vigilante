import assert from 'node:assert';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {
  captureContainerVolatiles,
  captureContainerDiff,
  createForensicsSnapshot,
  verifySnapshotIntegrity,
  listSavedSnapshots
} from '../src/engine/snapshot.js';

// Snapshot sealing fails closed without a provisioned key; configure one
// for this test process.
process.env.VIGILANTE_SNAPSHOT_KEY = 'test-snapshot-key';

async function runTests() {
  console.log('🧪 Testing Live Container Memory & Ephemeral Disk Snapshot Engine...');

  const tempBase = path.join(os.tmpdir(), `vigilante-snap-test-${Date.now()}`);
  const rootfsDir = path.join(tempBase, 'rootfs');
  const outputDir = path.join(tempBase, 'snapshots');
  await fs.mkdir(rootfsDir, { recursive: true });
  await fs.mkdir(outputDir, { recursive: true });

  // Create mock rootfs files
  await fs.mkdir(path.join(rootfsDir, 'tmp'), { recursive: true });
  await fs.writeFile(path.join(rootfsDir, 'tmp', 'malicious.sh'), '#!/bin/sh\nrm -rf /', 'utf8');
  await fs.writeFile(path.join(rootfsDir, 'app.conf'), 'PORT=8080\n', 'utf8');
  await fs.writeFile(path.join(rootfsDir, '.wh.old-config'), '', 'utf8'); // whiteout file

  // Test 1: captureContainerVolatiles
  const volatiles = await captureContainerVolatiles(process.pid);
  assert.ok(volatiles.pid === process.pid);
  assert.ok(Array.isArray(volatiles.openFds));
  console.log(`✔ Test 1 passed: captureContainerVolatiles captured process volatile metadata.`);

  // Test 2: captureContainerDiff
  const diff = await captureContainerDiff(rootfsDir);
  assert.strictEqual(diff.summary.totalFiles, 3);
  assert.strictEqual(diff.summary.suspiciousFiles, 1);
  const maliciousFile = diff.files.find(f => f.path.includes('malicious.sh'));
  assert.ok(maliciousFile);
  assert.strictEqual(maliciousFile.isSuspicious, true);
  assert.strictEqual(maliciousFile.sha256.length, 64);
  const whiteoutFile = diff.files.find(f => f.isWhiteout);
  assert.ok(whiteoutFile, 'Must identify .wh. whiteout file');
  console.log(`✔ Test 2 passed: captureContainerDiff identified ${diff.summary.suspiciousFiles} suspicious file and whiteout artifacts.`);

  // Test 3: createForensicsSnapshot
  const snapshotRes = await createForensicsSnapshot({
    podName: 'payment-processor-prod',
    containerId: 'c1234567890abcdef',
    pid: process.pid,
    rootfsDir
  }, { outputDir });

  assert.ok(snapshotRes.snapshotId.startsWith('snapshot-payment-processor-prod'));
  assert.strictEqual(snapshotRes.sha256Seal.length, 64);
  assert.strictEqual(snapshotRes.manifest.suspiciousFilesCount, 1);
  console.log(`✔ Test 3 passed: createForensicsSnapshot produced sealed archive with seal ${snapshotRes.sha256Seal.substring(0, 16)}...`);

  // Test 4: verifySnapshotIntegrity (Pristine)
  const verifyPristine = await verifySnapshotIntegrity(snapshotRes.snapshotDir);
  assert.strictEqual(verifyPristine.valid, true);
  assert.strictEqual(verifyPristine.expectedSeal, verifyPristine.calculatedSeal);
  console.log('✔ Test 4 passed: verifySnapshotIntegrity verified pristine bundle integrity.');

  // Test 5: verifySnapshotIntegrity (Tampered)
  const diskDiffPath = path.join(snapshotRes.snapshotDir, 'disk_diff.json');
  await fs.writeFile(diskDiffPath, '{"tampered": true}', 'utf8');
  const verifyTampered = await verifySnapshotIntegrity(snapshotRes.snapshotDir);
  assert.strictEqual(verifyTampered.valid, false, 'Tampered snapshot must fail verification');
  console.log('✔ Test 5 passed: verifySnapshotIntegrity caught modified disk diff tampering.');

  // Test 6: listSavedSnapshots
  const list = await listSavedSnapshots({ outputDir });
  assert.strictEqual(list.length, 1);
  assert.strictEqual(list[0].podName, 'payment-processor-prod');
  console.log(`✔ Test 6 passed: listSavedSnapshots retrieved ${list.length} stored container snapshot.`);

  // Test 7: traversal containment (H4) — a hostile podName /
  // containerId must not escape the snapshots dir. The old code
  // joined the raw values into the bundle path, so this input wrote
  // to <tempBase>/tmp/pwn-* instead of <outputDir>/snapshot-*.
  const evilRes = await createForensicsSnapshot({
    podName: '../../../tmp/pwn',
    containerId: '../../etc/passwd',
    pid: process.pid,
    rootfsDir
  }, { outputDir });
  assert.ok(!evilRes.snapshotId.includes('/'), `snapshotId must not contain path separators: ${evilRes.snapshotId}`);
  assert.ok(evilRes.snapshotDir.startsWith(outputDir + path.sep), `bundle escaped the snapshots dir: ${evilRes.snapshotDir}`);
  assert.strictEqual(await fs.stat(path.join(tempBase, 'tmp')).catch(() => null), null, 'traversal must not create <tempBase>/tmp');
  assert.strictEqual(evilRes.manifest.podName, '../../../tmp/pwn', 'manifest keeps the true pod identity');
  const evilVerify = await verifySnapshotIntegrity(evilRes.snapshotDir);
  assert.strictEqual(evilVerify.valid, true, 'sanitized snapshot must still verify pristine');
  console.log(`✔ Test 7 passed: traversal podName/containerId contained inside snapshots dir (${evilRes.snapshotId}).`);

  // Test 8: verifySnapshotIntegrity fails closed on corrupt bundles
  // (M19) — truncated or missing bundle files used to throw out of
  // the verifier instead of returning valid:false.
  await fs.writeFile(path.join(evilRes.snapshotDir, 'volatiles.json'), '{"truncated": ', 'utf8');
  const verifyCorrupt = await verifySnapshotIntegrity(evilRes.snapshotDir);
  assert.strictEqual(verifyCorrupt.valid, false, 'truncated volatiles.json must fail verification, not throw');
  assert.ok(verifyCorrupt.issue, 'corrupt bundle must carry an issue');
  await fs.rm(path.join(evilRes.snapshotDir, 'disk_diff.json'));
  const verifyMissing = await verifySnapshotIntegrity(evilRes.snapshotDir);
  assert.strictEqual(verifyMissing.valid, false, 'missing disk_diff.json must fail verification, not throw');
  console.log('✔ Test 8 passed: verifySnapshotIntegrity fails closed on truncated/missing bundle files.');


  // Test 9 (sweep4 B-2/B-3/B-27/B-28/B-59): fail-closed honesty
  await assert.rejects(() => captureContainerVolatiles(999999999), /does not exist/, 'bogus pid must fail closed');
  await assert.rejects(() => captureContainerVolatiles(-1), /positive integer/);
  await assert.rejects(() => captureContainerVolatiles('x'), /positive integer/);
  const mockVol = await captureContainerVolatiles(999999999, { allowSynthetic: true });
  assert.strictEqual(mockVol.synthetic, true);
  assert.strictEqual(mockVol.runner, 'none');
  await assert.rejects(() => captureContainerDiff(path.join(tempBase, 'no-such-dir')), /does not exist/);
  const emptyDiff = await captureContainerDiff('');
  assert.strictEqual(emptyDiff.incomplete, true, 'absent rootfs is incomplete, not clean');
  const cappedDiff = await captureContainerDiff(rootfsDir, { caps: { maxFiles: 1 } });
  assert.strictEqual(cappedDiff.incomplete, true, 'cap truncation marks incomplete');
  assert.ok(cappedDiff.errors.length >= 1);
  const noRootfs = await createForensicsSnapshot(
    { podName: 'p', containerId: 'c', pid: process.pid },
    { outputDir: path.join(tempBase, 'snaps2') }
  );
  assert.strictEqual(noRootfs.incomplete, true, 'snapshot without rootfs marked incomplete');
  assert.strictEqual(noRootfs.manifest.incomplete, true);
  assert.strictEqual((await verifySnapshotIntegrity(noRootfs.snapshotDir)).valid, true);
  // Transplanted bundle (renamed dir) must fail (B-28)
  const movedDir = path.join(tempBase, 'snaps2', 'snapshot-transplanted');
  await fs.rename(noRootfs.snapshotDir, movedDir);
  assert.strictEqual((await verifySnapshotIntegrity(movedDir)).valid, false, 'renamed bundle must fail verification');
  // Synthetic seal only on explicit opt-in, marked end to end (B-2)
  await assert.rejects(
    () => createForensicsSnapshot({ podName: 'p', containerId: 'c', pid: 999999999 }, { outputDir: path.join(tempBase, 'snaps3') }),
    /does not exist/
  );
  const synthSnap = await createForensicsSnapshot(
    { podName: 'p', containerId: 'c', pid: 999999999, rootfsDir },
    { outputDir: path.join(tempBase, 'snaps3'), allowSynthetic: true }
  );
  assert.strictEqual(synthSnap.synthetic, true);
  assert.strictEqual(synthSnap.manifest.synthetic, true);
  assert.strictEqual(synthSnap.manifest.runner, 'none');
  assert.strictEqual((await verifySnapshotIntegrity(synthSnap.snapshotDir)).valid, true);
  console.log('✔ Test 9 passed: B-2/B-3 fail-closed, B-28 transplant refusal, incomplete marking.');

  // Cleanup
  await fs.rm(tempBase, { recursive: true, force: true });

  console.log('🎉 All Live Container Memory & Ephemeral Disk Snapshot tests passed successfully!');
}

runTests().catch(err => {
  console.error('❌ Snapshot tests failed:', err);
  process.exit(1);
});
