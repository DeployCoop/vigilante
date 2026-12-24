import assert from 'node:assert';
import {
  generateBpfLsmPolicy,
  simulateLsmPolicyEvaluation,
  compileLsmRuleToFilter,
  exportLsmCSource,
  EPERM
} from '../src/engine/lsm.js';

console.log('🧪 Testing Kernel-Level eBPF LSM Policy Synthesizer Engine...');

// Test 1: compileLsmRuleToFilter
const filter1 = compileLsmRuleToFilter({ comm: 'bash', parentComm: 'nginx' });
assert.ok(filter1.includes('current_comm'), 'Must check current_comm');
assert.ok(filter1.includes('parent_comm'), 'Must check parent_comm');
console.log('✔ Test 1 passed: compileLsmRuleToFilter generates valid C BPF helper expressions.');

// Test 2: generateBpfLsmPolicy from YAML definition
const policyYaml = `
name: prod-container-containment
version: "1.2.0"
rules:
  - id: deny-web-shell
    name: Block Reverse Shells from Web Workers
    hook: bprm_check_security
    comm: ["bash", "sh", "nc"]
    parentComm: ["nginx", "node"]
    action: DENY
    mitre: T1059.004
    description: Prevents web servers from executing interactive shells
  - id: deny-preload-tampering
    name: Protect ld.so.preload
    hook: file_open
    path: "/etc/ld.so.preload"
    action: DENY
    mitre: T1574.006
    description: Blocks rootkit dynamic linker hijack
  - id: deny-c2-port
    name: Block Metasploit Default Port
    hook: socket_connect
    port: 4444
    action: DENY
    mitre: T1071
    description: In-kernel egress drop for port 4444
`;

const policy = generateBpfLsmPolicy(policyYaml);
assert.strictEqual(policy.name, 'prod-container-containment');
assert.strictEqual(policy.rulesCount, 3);
assert.strictEqual(policy.hooks.length, 3);
assert.ok(policy.cSource.includes('SEC("lsm/bprm_check_security")'));
assert.ok(policy.cSource.includes('SEC("lsm/file_open")'));
assert.ok(policy.cSource.includes('SEC("lsm/socket_connect")'));
assert.ok(policy.cSource.includes('#define EPERM 1'));
console.log('✔ Test 2 passed: generateBpfLsmPolicy synthesized C source and hook definitions.');

// Test 3: simulateLsmPolicyEvaluation - Block shell spawned by node
const blockedShellEvent = {
  hook: 'bprm_check_security',
  comm: 'bash',
  parentComm: 'node'
};
const evalBlocked = simulateLsmPolicyEvaluation(policy, blockedShellEvent);
assert.strictEqual(evalBlocked.allowed, false);
assert.strictEqual(evalBlocked.action, 'BLOCK');
assert.strictEqual(evalBlocked.returnCode, EPERM);
assert.strictEqual(evalBlocked.matchedRule, 'deny-web-shell');
assert.strictEqual(evalBlocked.mitreTechnique, 'T1059.004');
console.log('✔ Test 3 passed: simulateLsmPolicyEvaluation rejected unauthorized container reverse shell with -EPERM.');

// Test 4: simulateLsmPolicyEvaluation - Block file tampering and allow normal file access
const blockedFileEvent = {
  hook: 'file_open',
  path: '/etc/ld.so.preload'
};
const evalFileBlocked = simulateLsmPolicyEvaluation(policy, blockedFileEvent);
assert.strictEqual(evalFileBlocked.allowed, false);
assert.strictEqual(evalFileBlocked.returnCode, EPERM);
assert.strictEqual(evalFileBlocked.matchedRule, 'deny-preload-tampering');

const allowedFileEvent = {
  hook: 'file_open',
  path: '/var/log/app.log'
};
const evalFileAllowed = simulateLsmPolicyEvaluation(policy, allowedFileEvent);
assert.strictEqual(evalFileAllowed.allowed, true);
assert.strictEqual(evalFileAllowed.returnCode, 0);
console.log('✔ Test 4 passed: simulateLsmPolicyEvaluation protected ld.so.preload while permitting standard file access.');


// Test 5 (A-1 regression): non-DENY/BLOCK actions are rejected, never
// simulated as ALLOW while the generated C denies.
for (const badAction of ['AUDIT', 'ALLOW', 'audit', 'DENYY', 42]) {
  assert.throws(
    () => generateBpfLsmPolicy({ rules: [{ id: 'x', hook: 'bprm_check_security', comm: 'bash', action: badAction }] }),
    /unsupported LSM action/,
    `action ${badAction} must be rejected at synthesis`
  );
}
// Hand-supplied policies get the same fail-closed treatment in sim + export.
const auditPolicy = {
  name: 'hand', version: '1',
  rules: [{ id: 'a', name: 'a', hook: 'bprm_check_security', action: 'AUDIT', description: 'd', conditions: { comm: 'bash', parentComm: null, path: null, uid: null, port: null } }]
};
assert.throws(() => simulateLsmPolicyEvaluation(auditPolicy, { hook: 'bprm_check_security', comm: 'bash' }), /unsupported LSM action/);
assert.throws(() => exportLsmCSource(auditPolicy), /unsupported LSM action/);
// Parity: for each supported action, simulator verdict and C agree (deny).
for (const action of ['DENY', 'BLOCK', 'deny']) {
  const p = generateBpfLsmPolicy({ rules: [{ id: 'r', hook: 'bprm_check_security', comm: 'bash', action }] });
  assert.strictEqual(simulateLsmPolicyEvaluation(p, { hook: 'bprm_check_security', comm: 'bash' }).allowed, false);
  assert.ok(p.cSource.includes('return -EPERM;'), `${action} C must deny`);
  assert.strictEqual(simulateLsmPolicyEvaluation(p, { hook: 'bprm_check_security', comm: 'zsh' }).allowed, true);
}
console.log('✔ Test 5 passed: A-1 action allowlist {DENY,BLOCK} enforced at synthesis/sim/export with sim-C parity.');

// Test 6 (A-20 regression): condition values the C cannot express throw.
const badRules = [
  [{ hook: 'bprm_check_security', uid: 'abc' }, /'uid' must be an integer/],
  [{ hook: 'bprm_check_security', uid: NaN }, /'uid' must be an integer/],
  [{ hook: 'bprm_check_security', uid: -1 }, /'uid' must be an integer/],
  [{ hook: 'bprm_check_security', uid: 1.5 }, /'uid' must be an integer/],
  [{ hook: 'bprm_check_security', uid: 4294967296 }, /'uid' must be an integer/],
  [{ hook: 'bprm_check_security', uid: true }, /'uid' must be an integer/],
  [{ hook: 'socket_connect', port: 'http' }, /'port' must be an integer/],
  [{ hook: 'socket_connect', port: 65536 }, /'port' must be an integer/],
  [{ hook: 'socket_connect', port: -1 }, /'port' must be an integer/],
  [{ hook: 'bprm_check_security', comm: 'a'.repeat(16) }, /'comm' value exceeds 15 bytes/],
  [{ hook: 'bprm_check_security', comm: 'é'.repeat(8) }, /'comm' value exceeds 15 bytes/], // 16 UTF-8 bytes
  [{ hook: 'bprm_check_security', parentComm: 'a'.repeat(16) }, /'parentComm' value exceeds 15 bytes/],
  [{ hook: 'file_open', path: '/' + 'a'.repeat(64) }, /'path' value exceeds 64 bytes/],
  [{ hook: 'bprm_check_security', comm: [] }, /must not be an empty array/],
  [{ hook: 'file_open', path: [] }, /must not be an empty array/],
  [{ hook: 'bprm_check_security', comm: '' }, /non-empty string/],
  [{ hook: 'bprm_check_security', comm: ['bash', ''] }, /non-empty string/]
];
for (const [rule, pattern] of badRules) {
  assert.throws(() => generateBpfLsmPolicy({ rules: [{ id: 'bad', action: 'DENY', ...rule }] }), pattern,
    `rule ${JSON.stringify(rule)} must be rejected`);
  assert.throws(() => compileLsmRuleToFilter(rule), pattern,
    `compileLsmRuleToFilter must reject ${JSON.stringify(rule)} directly`);
}
// Boundary values are accepted and produce no NaN/invalid C fragments.
const boundary = generateBpfLsmPolicy({ rules: [
  { id: 'b1', hook: 'bprm_check_security', comm: 'a'.repeat(15), uid: 4294967295, action: 'DENY' },
  { id: 'b2', hook: 'file_open', path: '/' + 'a'.repeat(63), action: 'BLOCK' },
  { id: 'b3', hook: 'socket_connect', port: 65535, uid: 0, action: 'DENY' }
]});
assert.ok(!boundary.cSource.includes('NaN') && !boundary.cSource.includes('if (())') && !boundary.cSource.includes('if ()'), 'generated C must not contain NaN or empty condition groups');
console.log('✔ Test 6 passed: A-20 uid/port/comm/path validation rejects uncompilable/never-matching conditions; boundaries accepted.');

console.log('🎉 All Kernel-Level eBPF LSM Policy Synthesizer tests passed successfully!\n');
