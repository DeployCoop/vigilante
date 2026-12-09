import assert from 'node:assert';
import fs from 'node:fs/promises';
import {
  NETEXEC_PROFILES,
  checkNetexecInstalled,
  parseNetexecOutput,
  probeAuthProtocolsNative,
  runNetexecAudit,
  listSavedNetexecAudits,
  stageNetexecPassword,
  nativeFallbackFindings
} from '../src/engine/netexec.js';
import { getVigilanteNetexecDir } from '../src/engine/config.js';

async function runTests() {
  console.log('🧪 Testing NetExec Protocol & Credential Engine...');

  // Test 1: Profiles
  assert(Array.isArray(NETEXEC_PROFILES) && NETEXEC_PROFILES.length >= 3);
  const smbProf = NETEXEC_PROFILES.find(p => p.id === 'smb-signing');
  assert(smbProf);
  const args = smbProf.buildArgs('192.168.1.100');
  assert(args.includes('smb') && args.includes('192.168.1.100'));
  console.log('✔ Test 1 passed: NetExec profiles and argument builder verified.');

  // Test 2: Tool checks
  const tool = await checkNetexecInstalled();
  assert('installed' in tool && 'runner' in tool);
  console.log(`✔ Test 2 passed: checkNetexecInstalled returned status (runner: ${tool.runner}).`);

  // Test 3: Parse output lines
  const sampleOutput = `
SMB 10.0.0.15 445 DC01 [*] Windows 10 / Server 2019 (name:DC01) (domain:CORP) (signing:False) (SMBv1:False)
SMB 10.0.0.16 445 FILE01 [*] Windows Server 2022 (name:FILE01) (domain:CORP) (signing:True) (SMBv1:False)
`;
  const parsed = parseNetexecOutput(sampleOutput);
  assert.strictEqual(parsed.length, 2);
  assert.strictEqual(parsed[0].ip, '10.0.0.15');
  assert.strictEqual(parsed[0].smbSigning, 'False');
  assert.strictEqual(parsed[0].isVulnerableToRelay, true);
  assert.strictEqual(parsed[1].ip, '10.0.0.16');
  assert.strictEqual(parsed[1].smbSigning, 'True');
  assert.strictEqual(parsed[1].isVulnerableToRelay, false);
  console.log('✔ Test 3 passed: parseNetexecOutput accurately extracted protocol, signing status, and relay exposure.');

  // Test 4: Native protocol reachability probe
  const reachable = await probeAuthProtocolsNative('127.0.0.1');
  assert(Array.isArray(reachable) && reachable.length >= 3);
  console.log(`✔ Test 4 passed: probeAuthProtocolsNative probed ${reachable.length} authentication ports.`);

  // Test 5: Run audit and verify persistence
  const audit = await runNetexecAudit('127.0.0.1', 'smb-signing');
  assert(audit.id && audit.filePath);
  const saved = await listSavedNetexecAudits();
  assert(saved.length >= 1);
  console.log('✔ Test 5 passed: runNetexecAudit completed and recorded audit in directory.');

  // Test 6: R50 — password staging, synthetic fallback marking, and no
  // fabricated relay verdicts
  const netexecDir = getVigilanteNetexecDir();

  // 6a: a password is staged into a 0600 temp file; argv gets the path.
  const staged = await stageNetexecPassword({ password: 's3cret-p@ss' }, netexecDir);
  assert(staged.passwordArg && staged.passwordArg !== 's3cret-p@ss', 'argv must carry a file path, never the secret');
  assert(staged.passwordArg.startsWith(netexecDir), 'Staged file must live in the netexec dir');
  const stagedStat = await fs.stat(staged.passwordArg);
  assert.strictEqual(stagedStat.mode & 0o777, 0o600, 'Staged password file must be 0600');
  assert.strictEqual((await fs.readFile(staged.passwordArg, 'utf8')).trim(), 's3cret-p@ss');
  await staged.cleanup();
  await assert.rejects(fs.stat(staged.passwordArg), /ENOENT/, 'Cleanup must delete the staged file');

  // 6b: an operator-managed password file passes through untouched.
  const passthrough = await stageNetexecPassword({ passwordFile: '/etc/vigilante/netexec-pass.txt' }, netexecDir);
  assert.strictEqual(passthrough.passwordArg, '/etc/vigilante/netexec-pass.txt');
  await passthrough.cleanup();

  // 6c: no password at all stages nothing.
  const empty = await stageNetexecPassword({}, netexecDir);
  assert.strictEqual(empty.passwordArg, null);
  await empty.cleanup();

  // 6d: the native fallback never claims a relay verdict for open ports.
  const fallbackFindings = nativeFallbackFindings('10.0.0.5', [
    { protocol: 'SMB', port: 445, open: true },
    { protocol: 'LDAP', port: 389, open: false }
  ]);
  assert.strictEqual(fallbackFindings.length, 1, 'Only open ports produce findings');
  assert.strictEqual(fallbackFindings[0].isVulnerableToRelay, null, 'Relay exposure is UNKNOWN for merely-open ports, not false');
  assert.strictEqual(fallbackFindings[0].smbSigning, 'unknown');

  // 6e: a run with no NetExec binary is marked synthetic (AGENTS.md Rule 4).
  const toolStatus = await checkNetexecInstalled();
  const fallbackAudit = await runNetexecAudit('127.0.0.1', 'smb-signing', { password: 's3cret-p@ss' });
  // The fallback runner is 'native-fallback' (see checkNetexecInstalled),
  // not 'none' — 'none' is only the value written into the record.
  if (toolStatus.runner !== 'host' && toolStatus.runner !== 'docker') {
    assert.strictEqual(fallbackAudit.synthetic, true);
    assert.strictEqual(fallbackAudit.runner, 'none');
    assert.strictEqual(fallbackAudit.status, 'UNKNOWN');
    const fallbackRecord = JSON.parse(await fs.readFile(fallbackAudit.filePath, 'utf8'));
    assert.strictEqual(fallbackRecord.synthetic, true);
    assert.strictEqual(fallbackRecord.status, 'UNKNOWN');
    assert(!JSON.stringify(fallbackRecord).includes('s3cret-p@ss'), 'The secret must not be persisted in the record');
  } else {
    console.log(`   (NetExec is installed via ${toolStatus.runner}; fallback-marking assertions skipped)`);
  }
  // The staged password file must not survive the run either way.
  const dirAfter = await fs.readdir(netexecDir);
  assert(!dirAfter.some(f => f.startsWith('netexec-pass-')), 'No staged password file may survive the run');
  console.log('✔ Test 6 passed: password staged to a 0600 file (path on argv, cleaned up), fallback marked synthetic/runner none/status UNKNOWN, relay verdict null for open ports.');

  console.log('🎉 ALL 6 NETEXEC TESTS PASSED SUCCESSFULLY!\n');
}

runTests().catch(err => {
  console.error('✖ NetExec test failed:', err);
  process.exit(1);
});
