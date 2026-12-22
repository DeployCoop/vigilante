import assert from 'node:assert';
import {
  generateQuarantineNetworkPolicy,
  isolatePod,
  freezePod,
  blockIp,
  quarantineAccount,
  listActiveContainments,
  releaseContainment,
  pickUniquePodSelector,
  validateContainmentRecord
} from '../src/engine/soar.js';

async function runTests() {
  console.log('🧪 Testing SOAR & Active Containment Engine...');

  // Test 1: Quarantine NetworkPolicy Generation
  const np = generateQuarantineNetworkPolicy({
    podName: 'payment-gateway-7b98d45-zx92',
    namespace: 'tenant-prod',
    labels: { app: 'payment-gateway' }
  });

  assert(np.includes('kind: NetworkPolicy'), 'Must be a NetworkPolicy');
  assert(np.includes('name: quarantine-payment-gateway'), 'Must have quarantine name');
  assert(np.includes('policyTypes:'), 'Must specify policyTypes');
  assert(np.includes('- Ingress'), 'Must include Ingress');
  assert(np.includes('- Egress'), 'Must include Egress');
  assert(np.includes('ingress: []'), 'Ingress must be completely empty');
  assert(np.includes('egress: []'), 'Egress must be completely empty');
  console.log('✔ Test 1 passed: Zero-trust quarantine NetworkPolicy YAML generated successfully.');

  // Test 2: Isolate Pod
  // AB-1/AB-2: cluster+provider are required; a guessed selector or
  // ambient apply must never happen.
  await assert.rejects(
    () => isolatePod({ podName: 'auth-svc-6df459-jk88', namespace: 'tenant-prod' }),
    /clusterName and provider are required/
  );
  assert.throws(
    () => generateQuarantineNetworkPolicy({ podName: 'x-1', namespace: 'tenant-prod' }),
    /explicit pod labels are required/
  );
  const isolation = await isolatePod({
    podName: 'auth-svc-6df459-jk88',
    namespace: 'tenant-prod',
    clusterName: 'vigilante-dev',
    provider: 'k3d',
    reason: 'Suspected Cobalt Strike beacon detected'
  });
  assert(isolation.clusterName === 'vigilante-dev' && isolation.provider === 'k3d');
  assert(isolation.evidenceSigning && isolation.evidenceSigning.attempted === true);

  assert(isolation.containmentId.startsWith('cont-'), 'Must have containment ID');
  assert(isolation.type === 'NETWORK_ISOLATION');
  assert(isolation.target === 'auth-svc-6df459-jk88');
  assert(!isolation.policyYaml || isolation.policyYaml.includes('quarantine-auth-svc'), 'Policy YAML, when rendered, names the quarantine policy');
  // R01 honest reporting: ACTIVE only when the policy was actually applied;
  // without a reachable cluster the record is STAGED, never ACTIVE.
  assert(isolation.status === (isolation.appliedToCluster ? 'ACTIVE' : 'STAGED'), `status must match appliedToCluster, got ${isolation.status}/${isolation.appliedToCluster}`);
  assert(isolation.active === isolation.appliedToCluster, 'active must equal appliedToCluster');
  assert(isolation.appliedToCluster === false, 'No cluster is reachable in this environment, so the apply must fail honestly');
  assert(typeof isolation.applyError === 'string' && isolation.applyError.length > 0, 'Failed apply must record applyError');
  console.log(`✔ Test 2 passed: isolatePod created signed containment ${isolation.containmentId} (status ${isolation.status}, appliedToCluster ${isolation.appliedToCluster}).`);

  // Test 3: Freeze Pod
  const freeze = await freezePod({
    podName: 'worker-queue-99f2b-vv01',
    namespace: 'background',
    reason: 'Cryptominer process execution'
  });

  assert(freeze.type === 'CONTAINER_FREEZE');
  assert(freeze.target === 'worker-queue-99f2b-vv01');
  // R01: freezePod has no live freeze mechanism, so it is always STAGED —
  // the old code claimed FROZEN while the pod kept running.
  assert(freeze.status === 'STAGED', `freeze must be STAGED, got ${freeze.status}`);
  assert(freeze.active === false, 'staged freeze must not be active');
  assert(freeze.appliedToCluster === false, 'staged freeze must not claim cluster application');
  assert(freeze.executed === false, 'staged freeze must not claim execution');
  console.log(`✔ Test 3 passed: freezePod recorded staged freeze action ${freeze.containmentId}.`);

  // Test 4: Block IP
  const blocked = await blockIp({
    ip: '198.51.100.23',
    reason: 'Feodo Tracker verified C2 endpoint'
  });

  assert(blocked.type === 'IP_BLOCK');
  assert(blocked.target === '198.51.100.23');
  // R01: blockIp renders the iptables rule but never executes it, so it is
  // always STAGED — the old code claimed BLOCKED while the IP stayed open.
  assert(blocked.status === 'STAGED', `block must be STAGED, got ${blocked.status}`);
  assert(blocked.active === false, 'staged block must not be active');
  assert(blocked.appliedToCluster === false, 'staged block must not claim cluster application');
  assert(blocked.executed === false, 'staged block must not claim execution');
  assert(blocked.iptablesRule === 'iptables -I INPUT -s 198.51.100.23 -j DROP', 'Staged iptables rule must be rendered for the validated IP');
  // R01: an invalid IP is rejected before any record is written.
  await assert.rejects(() => blockIp({ ip: 'not-an-ip', reason: 'bad ip' }), /Invalid IP address/);
  await assert.rejects(() => blockIp({ ip: '198.51.100.23\n198.51.100.24', reason: 'newline injection' }), /Invalid IP address/);
  console.log(`✔ Test 4 passed: blockIp recorded staged IP block ${blocked.containmentId} and rejects invalid IPs.`);

  // Test 5: Quarantine Account
  const account = await quarantineAccount({
    accountName: 'service-account-checkout',
    namespace: 'tenant-prod',
    reason: 'Stolen token observed in lateral movement'
  });

  assert(account.type === 'ACCOUNT_QUARANTINE');
  assert(account.target === 'service-account-checkout');
  // R01: no account revocation is performed, so it is always STAGED —
  // the old code claimed REVOKED while the account stayed live.
  assert(account.status === 'STAGED', `quarantine must be STAGED, got ${account.status}`);
  assert(account.active === false, 'staged quarantine must not be active');
  assert(account.appliedToCluster === false, 'staged quarantine must not claim cluster application');
  console.log(`✔ Test 5 passed: quarantineAccount recorded staged account quarantine ${account.containmentId}.`);

  // Test 6: List Active Containments
  const containments = await listActiveContainments();
  assert(Array.isArray(containments));
  assert(containments.length >= 4, 'Must list containments (staged included, RELEASED excluded)');
  const found = containments.find(c => c.containmentId === isolation.containmentId);
  // R01: the listing must not force-mark records active — a staged record
  // stays inactive even though it is listed.
  assert(found, 'Isolation record must be listed');
  assert(found.active === found.appliedToCluster, `listed active must equal appliedToCluster, got ${found.active}/${found.appliedToCluster}`);
  assert(found.status === (found.appliedToCluster ? 'ACTIVE' : 'STAGED'), `listed status must match appliedToCluster, got ${found.status}`);
  const foundFreeze = containments.find(c => c.containmentId === freeze.containmentId);
  assert(foundFreeze && foundFreeze.active === false && foundFreeze.status === 'STAGED', 'Staged freeze must be listed as inactive');
  console.log(`✔ Test 6 passed: listActiveContainments listed ${containments.length} containments with honest active flags.`);

  // Test 7: Release Containment
  const released = await releaseContainment(isolation.containmentId);
  assert(released.success === true);
  assert(released.record.active === false);
  const updatedList = await listActiveContainments();
  const releasedEntry = updatedList.find(c => c.containmentId === isolation.containmentId);
  assert(!releasedEntry, 'RELEASED records are excluded from listActiveContainments');
  console.log(`✔ Test 7 passed: releaseContainment un-isolated ${isolation.containmentId} cleanly.`);

  // Test 8: AB-1 unique selector selection / ambiguity refusal
  const podA = { metadata: { name: 'a-1', uid: 'uid-a', labels: { app: 'web', 'pod-template-hash': 'h1' } } };
  const podB = { metadata: { name: 'a-2', uid: 'uid-b', labels: { app: 'web', 'pod-template-hash': 'h1' } } };
  assert.equal(pickUniquePodSelector(podA, [podA, podB]), null, 'shared labels are ambiguous');
  const podC = { metadata: { name: 'c-1', uid: 'uid-c', labels: { app: 'api' } } };
  assert.deepEqual(pickUniquePodSelector(podC, [podA, podC]), { app: 'api' });
  console.log('✔ Test 8 passed: selector must uniquely identify the target pod.');

  // Test 9: AB-3 schema validation binds policy/cluster
  const tampered = {
    containmentId: 'cont-abc', id: 'cont-abc', type: 'NETWORK_ISOLATION',
    target: 'web-1', namespace: 'prod', status: 'ACTIVE', appliedToCluster: true,
    policyName: 'someone-elses-policy'
  };
  assert.equal(validateContainmentRecord(tampered, 'cont-abc').valid, false);
  console.log('✔ Test 9 passed: tampered containment record fails validation.');

  console.log('🎉 ALL 9 SOAR CONTAINMENT TESTS PASSED SUCCESSFULLY!\n');
}

runTests().catch(err => {
  console.error('❌ SOAR Engine test failed:', err);
  process.exit(1);
});
