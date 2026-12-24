import assert from 'node:assert';
import {
  parseKallsyms,
  detectSyscallHooking,
  detectHiddenModules,
  analyzeKernelTaint,
  scanRootkitArtifacts,
  generateRootkitReport,
  TAINT_FLAGS,
  ROOTKIT_SIGNATURES
} from '../src/engine/rootkit.js';

async function runTests() {
  console.log('🧪 Testing Ring-0 Kernel Hook & Syscall Rootkit Hunter Engine...');

  // Test 1: parseKallsyms
  const mockKallsyms = `
ffffffff81000000 T _text
ffffffff81200000 T sys_call_table
ffffffff81250100 T sys_read
ffffffff81250200 T sys_write
ffffffff81250300 T sys_openat
ffffffffa0123000 t sys_execve [diamorphine]
ffffffff81800000 T sys_getdents64
ffffffff81a00000 T _etext
0000000000000000 t restricted_symbol
`;

  const parsed = parseKallsyms(mockKallsyms);
  assert.strictEqual(parsed.length, 9, 'Must parse exactly 9 symbols');
  const textSym = parsed.find(s => s.name === '_text');
  assert.ok(textSym, '_text symbol must exist');
  assert.strictEqual(textSym.numAddress > 0n, true, 'numAddress must be converted to BigInt');
  const restricted = parsed.find(s => s.name === 'restricted_symbol');
  assert.strictEqual(restricted.isHashed, true, 'Zero-address symbols must be marked isHashed');
  console.log(`✔ Test 1 passed: parseKallsyms parsed ${parsed.length} symbols with BigInt addresses.`);

  // Test 2: detectSyscallHooking
  const baseline = {
    sys_read: { address: 'ffffffff81250100' },
    sys_write: { address: 'ffffffff81250999' } // simulate mismatch
  };

  const anomalies = detectSyscallHooking(parsed, baseline);
  assert.ok(anomalies.length >= 2, 'Must detect at least 2 syscall anomalies');
  
  // Hijacked by diamorphine module
  const hijacked = anomalies.find(a => a.hookType === 'LKM_MODULE_HIJACK' && a.syscall === 'sys_execve');
  assert.ok(hijacked, 'Must detect sys_execve hijacked by diamorphine LKM');
  assert.strictEqual(hijacked.severity, 'CRITICAL');

  // Baseline address mismatch for sys_write
  const mismatch = anomalies.find(a => a.hookType === 'BASELINE_ADDRESS_MISMATCH' && a.syscall === 'sys_write');
  assert.ok(mismatch, 'Must detect sys_write baseline address mismatch');
  console.log(`✔ Test 2 passed: detectSyscallHooking flagged ${anomalies.length} hook anomalies including LKM hijack.`);

  // Test 3: detectHiddenModules (Diamorphine / Reptile unlinking)
  const mockProcModules = `
ext4 614400 1 - Live 0xffffffffa0000000
tcp_cubic 16384 1 - Live 0xffffffffa0010000
overlay 143360 2 - Live 0xffffffffa0020000
`;
  const mockSysModules = [
    'ext4',
    'tcp_cubic',
    'overlay',
    'reptile_core',      // HIDDEN LKM
    'diamorphine_secret' // HIDDEN LKM
  ];

  const hiddenRes = detectHiddenModules(mockProcModules, mockSysModules);
  assert.strictEqual(hiddenRes.totalProcModules, 3);
  assert.strictEqual(hiddenRes.totalSysfsModules, 5);
  assert.strictEqual(hiddenRes.hiddenModules.length, 2, 'Must find 2 unlinked hidden modules');
  assert.ok(hiddenRes.hiddenModules.some(m => m.name === 'reptile_core'));
  assert.ok(hiddenRes.hiddenModules.some(m => m.name === 'diamorphine_secret'));
  console.log(`✔ Test 3 passed: detectHiddenModules caught ${hiddenRes.hiddenModules.length} hidden kernel modules.`);

  // Test 4: analyzeKernelTaint
  // Bit 12 (4096 = OUT_OF_TREE_MODULE) + Bit 1 (2 = FORCED_MODULE) = 4098
  const taintAnalysis = analyzeKernelTaint(4098);
  assert.strictEqual(taintAnalysis.isTainted, true);
  assert.strictEqual(taintAnalysis.activeFlagsCount, 2);
  assert.ok(taintAnalysis.flags.some(f => f.flag === 'FORCED_MODULE'));
  assert.ok(taintAnalysis.flags.some(f => f.flag === 'OUT_OF_TREE_MODULE'));
  assert.strictEqual(taintAnalysis.riskAssessment, 'HIGH_RISK_TAINTED');

  const pristineAnalysis = analyzeKernelTaint(0);
  assert.strictEqual(pristineAnalysis.isTainted, false);
  assert.strictEqual(pristineAnalysis.riskAssessment, 'PRISTINE_UNTAINTED');
  console.log('✔ Test 4 passed: analyzeKernelTaint accurately decoded Linux kernel taint bitmasks.');

  // Test 5: scanRootkitArtifacts
  const mockEnv = { LD_PRELOAD: '/tmp/malicious.so' };
  const mockFiles = [
    '/var/log/syslog',
    '/root/reptile_client',
    '/lib/modules/diamorphine.ko',
    '/home/user/app.js'
  ];

  const artifactFindings = scanRootkitArtifacts({ env: mockEnv, fileList: mockFiles });
  assert.ok(artifactFindings.length >= 3, 'Must flag LD_PRELOAD and 2 rootkit prefix files');
  assert.ok(artifactFindings.some(f => f.type === 'LD_PRELOAD_ENV_INJECTION'));
  assert.ok(artifactFindings.some(f => f.target.includes('reptile_client')));
  assert.ok(artifactFindings.some(f => f.target.includes('diamorphine.ko')));
  console.log(`✔ Test 5 passed: scanRootkitArtifacts identified ${artifactFindings.length} rootkit artifacts.`);

  // Test 6: generateRootkitReport
  const report = generateRootkitReport({
    syscallAnomalies: anomalies,
    hiddenModules: hiddenRes.hiddenModules,
    taintAssessment: taintAnalysis,
    artifacts: artifactFindings
  });
  assert.strictEqual(report.overallStatus, 'COMPROMISED_CRITICAL');
  assert.ok(report.summary.critical >= 2);
  assert.ok(report.summary.isKernelTainted);
  console.log(`✔ Test 6 passed: generateRootkitReport produced summary with overallStatus: ${report.overallStatus}.`);

  // Test 7 (B-9 regression, High): nothing scanned => UNKNOWN, never
  // CLEAN; hashed kallsyms => UNKNOWN; CLEAN only with full coverage.
  const emptyReport = generateRootkitReport();
  assert.strictEqual(emptyReport.overallStatus, 'UNKNOWN', 'Default report with no data must be UNKNOWN');
  assert.strictEqual(emptyReport.taintAssessment.riskAssessment, 'UNKNOWN');
  assert.strictEqual(emptyReport.taintAssessment.isTainted, null);
  assert.strictEqual(emptyReport.summary.fullyAssessed, false);

  const hashedSymbols = parseKallsyms('0000000000000000 T sys_read\n0000000000000000 T _text\n0000000000000000 T _etext');
  const hashedAnomalies = detectSyscallHooking(hashedSymbols);
  assert.strictEqual(hashedAnomalies.length, 0);
  assert.strictEqual(hashedAnomalies.coverage.assessed, false, 'Zeroed kallsyms must not count as scanned');
  const hashedReport = generateRootkitReport({
    syscallAnomalies: hashedAnomalies,
    coverage: { syscall: hashedAnomalies.coverage, hiddenModules: true, taint: true, artifacts: true },
    taintAssessment: analyzeKernelTaint(0)
  });
  assert.strictEqual(hashedReport.overallStatus, 'UNKNOWN', 'Hashed kallsyms must yield UNKNOWN, not CLEAN');

  const cleanReport = generateRootkitReport({
    syscallAnomalies: [],
    hiddenModules: [],
    artifacts: [],
    taintAssessment: analyzeKernelTaint(0),
    coverage: { syscall: true, hiddenModules: true, taint: true, artifacts: true }
  });
  assert.strictEqual(cleanReport.overallStatus, 'CLEAN', 'Full coverage with no findings may report CLEAN');
  console.log('✔ Test 7 passed: B-9 unscanned/hashed checks report UNKNOWN; CLEAN requires full coverage.');

  // Test 8 (B-29): sysfs built-ins, sys_call_table in .rodata, and
  // ftrace symbol presence do not fire on healthy kernels.
  const builtinRes = detectHiddenModules(mockProcModules, ['ext4', 'workqueue', 'debugfs', 'tracepoint']);
  assert.strictEqual(builtinRes.hiddenModules.length, 0, 'Known sysfs built-ins must not be flagged');
  const withBuiltinFile = detectHiddenModules(mockProcModules, ['ext4', 'my_builtin'],
    { modulesBuiltinContent: 'kernel/drivers/my_builtin.ko\n' });
  assert.strictEqual(withBuiltinFile.hiddenModules.length, 0, 'modules.builtin entries must be excluded');
  assert.strictEqual(hiddenRes.hiddenModules[0].severity, 'MEDIUM',
    'Sysfs-only suspects are MEDIUM without modules.builtin proof (intentional downgrade from CRITICAL)');

  const healthySymbols = parseKallsyms(`
ffffffff81000000 T _text
ffffffff82a00000 R sys_call_table
ffffffff81250100 T sys_read
ffffffff81a00000 T _etext
ffffffff81300000 T kprobe_ftrace_handler
`);
  const healthyAnomalies = detectSyscallHooking(healthySymbols);
  assert.strictEqual(healthyAnomalies.length, 0,
    `sys_call_table outside text + ftrace symbols must not fire, got ${JSON.stringify([...healthyAnomalies])}`);
  // Malformed symbol objects must not crash (B-57).
  assert.doesNotThrow(() => detectSyscallHooking([{ name: 42 }, null, {}, { name: 'sys_read' }]));
  console.log('✔ Test 8 passed: B-29 healthy-kernel false positives removed; malformed symbols tolerated.');

  // Test 9 (B-30/B-57): garbage/absent taint is UNKNOWN, unknown bits
  // decode, HIGH taint folds into overall status, unreadable preload
  // is a finding, signature matching is anchored.
  assert.strictEqual(analyzeKernelTaint('garbage').riskAssessment, 'UNKNOWN');
  assert.strictEqual(analyzeKernelTaint('garbage').isTainted, null);
  assert.strictEqual(analyzeKernelTaint().riskAssessment, 'UNKNOWN', 'Absent taint must not be PRISTINE');
  const unknownBit = analyzeKernelTaint(1 << 20);
  assert.strictEqual(unknownBit.activeFlagsCount, 1);
  assert.strictEqual(unknownBit.riskAssessment, 'UNKNOWN_TAINT_BITS');

  const highTaintReport = generateRootkitReport({
    taintAssessment: analyzeKernelTaint(8192), // UNSIGNED_MODULE, HIGH
    coverage: { syscall: true, hiddenModules: true, taint: true, artifacts: true }
  });
  assert.strictEqual(highTaintReport.overallStatus, 'SUSPICIOUS_HIGH', 'HIGH taint alone must not read as mere WARNING');

  // A directory as the preload path is unreadable (EISDIR), not absent.
  const unreadable = scanRootkitArtifacts({ env: {}, fileList: [], ldPreloadPath: '/tmp' });
  assert.ok(unreadable.some(f => f.type === 'LD_PRELOAD_FILE_UNREADABLE'),
    'Unreadable ld.so.preload must be a finding, not silence');

  const anchored = scanRootkitArtifacts({
    env: {},
    ldPreloadPath: '/nonexistent-ld-so-preload-for-test',
    fileList: ['/home/user/adorable.js', '/opt/reptile_client', '/lib/diamorphine.ko']
  });
  assert.ok(!anchored.some(f => f.target.includes('adorable')), 'adorable.js must not match Adore signature');
  assert.strictEqual(anchored.filter(f => f.type === 'ROOTKIT_FILE_SIGNATURE_MATCH').length, 2);
  console.log('✔ Test 9 passed: B-30/B-57 taint fails soft no more; preload unreadable flagged; signatures anchored.');

  console.log('🎉 All Kernel Hook & Syscall Rootkit Hunter tests passed successfully!');
}

runTests().catch(err => {
  console.error('❌ Rootkit Hunter tests failed:', err);
  process.exit(1);
});
