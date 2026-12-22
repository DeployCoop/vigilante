import assert from 'node:assert';
import fs from 'node:fs/promises';
import {
  ZAP_PROFILES,
  checkZapAvailable,
  runZapScan,
  listSavedZapScans,
  validateZapBaseUrl
} from '../src/engine/zap.js';
import { getHostEvidenceDir } from '../src/engine/config.js';

async function runTests() {
  console.log('🧪 Testing OWASP ZAP DAST Engine...');

  // Test 1: Profiles
  assert(Array.isArray(ZAP_PROFILES) && ZAP_PROFILES.length >= 3);
  const spiderProf = ZAP_PROFILES.find(p => p.id === 'spider');
  assert(spiderProf && spiderProf.scanType === 'spider');
  console.log('✔ Test 1 passed: ZAP profiles validated.');

  // Test 2: Availability check
  const avail = await checkZapAvailable('http://127.0.0.1:9999');
  assert('reachable' in avail && 'version' in avail);
  console.log(`✔ Test 2 passed: checkZapAvailable handled offline daemon gracefully (reachable: ${avail.reachable}).`);

  // Test 3: Run scan and verify emulation fallback & saved records
  const scan = await runZapScan('http://target.local', 'spider');
  assert(scan.id && scan.filePath);
  assert(Array.isArray(scan.alerts) && scan.alerts.length >= 1);
  // CDE-4: status/error/spider completion on the record; synthetic
  // fallback is UNKNOWN, never a clean COMPLETED.
  assert(['COMPLETED', 'ERROR', 'UNKNOWN'].includes(scan.status));
  assert('error' in scan && 'spiderComplete' in scan);
  if (scan.synthetic) assert.strictEqual(scan.status, 'UNKNOWN');
  const saved = await listSavedZapScans();
  assert(saved.length >= 1);
  assert('synthetic' in saved[0] && 'status' in saved[0] && 'runner' in saved[0],
    'Saved-scan list must keep provenance (CDE-4)');
  console.log('✔ Test 3 passed: runZapScan executed, recorded alerts, and saved signed evidence.');

  // Test 4: R39 — ZAP base URL allowlist (loopback / *.vigilante.local /
  // private IP only; no credentials, http(s) only)
  for (const ok of [
    'http://zap.vigilante.local',
    'http://127.0.0.1:8080',
    'https://10.0.0.5:8443',
    'http://localhost:8080',
    'http://[::1]:8080',
    'http://192.168.1.10/'
  ]) {
    assert.doesNotThrow(() => validateZapBaseUrl(ok), `Must accept ${ok}`);
  }
  for (const bad of [
    'http://example.com',
    'https://8.8.8.8',
    'ftp://127.0.0.1',
    'http://user:pass@127.0.0.1',
    'http://169.254.169.254/latest/meta-data/',
    'not-a-url',
    ''
  ]) {
    assert.throws(() => validateZapBaseUrl(bad), /not allowed|must be|Invalid/, `Must reject ${bad}`);
  }
  // The allowlist also applies to the availability probe (throws, not "offline").
  await assert.rejects(checkZapAvailable('http://example.com'), /not allowed/);
  console.log('✔ Test 4 passed: validateZapBaseUrl accepts loopback/private/vigilante.local and rejects public URLs, credentials, and non-http schemes.');

  // Test 5: R51 — the evidence file lands via the positional
  // saveEvidenceFile(networkCidr, hostIp, fileName, content) signature.
  const evidenceDir = getHostEvidenceDir('scans', 'target.local');
  const evidenceFiles = await fs.readdir(evidenceDir);
  assert(evidenceFiles.includes(`${scan.id}.json`), `Evidence file ${scan.id}.json must exist in ${evidenceDir}`);
  const evidenceRecord = JSON.parse(await fs.readFile(`${evidenceDir}/${scan.id}.json`, 'utf8'));
  assert.strictEqual(evidenceRecord.id, scan.id);
  console.log('✔ Test 5 passed: runZapScan evidence saved at evidence/scans/target.local/<scanId>.json.');

  console.log('🎉 ALL 5 ZAP TESTS PASSED SUCCESSFULLY!\n');
}

runTests().catch(err => {
  console.error('✖ ZAP test failed:', err);
  process.exit(1);
});
