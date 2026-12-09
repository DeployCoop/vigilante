import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {
  generateCanaryServiceAccount,
  generateCanarySecret,
  generateDecoyDeploymentYaml,
  detectCanaryTripped,
  triggerCanaryAlarm,
  listActiveCanaries,
  registerCanaryAsset,
  startCanaryWebhookListener,
  signCanaryCallback
} from '../src/engine/deception.js';

function assertThrowsDnsLabel(fn) {
  let threw = false;
  try {
    fn();
  } catch (err) {
    threw = true;
    if (!/DNS label/i.test(err.message)) throw new Error(`Expected a DNS-label error, got: ${err.message}`);
  }
  if (!threw) throw new Error('Expected an invalid DNS label to throw');
}

async function runTests() {
  console.log('🧪 Testing Autonomous Deception Mesh ("Canary Kube")...');

  // Setup isolated XDG config home
  const tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-test-canary-'));
  process.env.XDG_CONFIG_HOME = tempDir;

  // Test 1: Generate Canary ServiceAccount
  const saCanary = generateCanaryServiceAccount('cluster-admin-decoy', 'kube-system');
  if (!saCanary.yaml.includes('cluster-admin-decoy')) throw new Error('Canary SA manifest missing name');
  if (!saCanary.canary.tokenSignature) throw new Error('Missing tokenSignature in Canary SA');
  // R12: the decoy must NOT bind a live privileged identity. The bait
  // name stays, but the binding points at a dedicated no-permissions
  // ClusterRole — never the real cluster-admin role.
  if (saCanary.yaml.includes('name: cluster-admin\n')) throw new Error('Canary SA must not bind the real cluster-admin ClusterRole');
  if (!saCanary.yaml.includes('name: vigilante-canary-noop')) throw new Error('Canary SA must bind the vigilante-canary-noop role');
  if (!saCanary.yaml.includes('kind: ClusterRole')) throw new Error('Canary manifest must include the no-op ClusterRole');
  if (saCanary.canary.roleRef !== 'vigilante-canary-noop') throw new Error('Canary record must report roleRef vigilante-canary-noop');
  if (saCanary.canary.privileges !== 'none') throw new Error('Canary record must report privileges none');
  // R12: name/namespace are validated as DNS labels before rendering.
  assertThrowsDnsLabel(() => generateCanaryServiceAccount('Bad_Name!', 'kube-system'));
  assertThrowsDnsLabel(() => generateCanaryServiceAccount('cluster-admin-decoy', 'bad namespace'));
  await registerCanaryAsset(saCanary.canary);
  console.log(`✔ Test 1 passed: Canary ServiceAccount created & registered (${saCanary.canary.id}) with a no-permissions role binding.`);

  // Test 2: Generate Canary Secrets
  const secCanary = generateCanarySecret('aws-staging-creds', 'default', 'aws_key');
  if (!secCanary.yaml.includes('AWS_ACCESS_KEY_ID')) throw new Error('Canary Secret manifest missing AWS_ACCESS_KEY_ID');
  await registerCanaryAsset(secCanary.canary);
  console.log(`✔ Test 2 passed: Canary Secret created & registered (${secCanary.canary.id}).`);

  // Test 3: Generate Decoy Honeypot Deployment
  const decoySmb = generateDecoyDeploymentYaml('smb', { namespace: 'default' });
  if (!decoySmb.yaml.includes('decoy-smb')) throw new Error('Decoy deployment missing name');
  await registerCanaryAsset(decoySmb.canary);
  console.log(`✔ Test 3 passed: Decoy honeypot manifest generated (${decoySmb.canary.id}).`);

  // Test 4: List active canaries
  const registered = await listActiveCanaries();
  if (registered.length < 3) throw new Error(`Expected at least 3 canaries, got: ${registered.length}`);
  console.log(`✔ Test 4 passed: listActiveCanaries enumerated ${registered.length} registered assets.`);

  // Test 5: Detect Canary Tripped
  const mockAuditLogs = [
    {
      user: 'attacker-pod',
      pod: 'compromised-pod-x7',
      sourceIp: '10.42.0.77',
      requestURI: `/api/v1/namespaces/kube-system/serviceaccounts/cluster-admin-decoy`,
      verb: 'get'
    },
    {
      user: 'innocent-pod',
      pod: 'frontend-pod-1',
      sourceIp: '10.42.0.12',
      requestURI: '/api/v1/namespaces/default/pods',
      verb: 'list'
    },
    {
      user: 'exfil-script',
      pod: 'compromised-pod-x7',
      sourceIp: '10.42.0.77',
      rawPayload: `Found credential with signature: ${secCanary.canary.tokenSignature}`
    }
  ];

  const trips = detectCanaryTripped(mockAuditLogs, registered);
  if (trips.length !== 2) throw new Error(`Expected 2 tripped canaries, got: ${trips.length}`);
  console.log(`✔ Test 5 passed: detectCanaryTripped accurately flagged ${trips.length} unauthorized interactions.`);

  // Test 6: Trigger Canary Alarm and SOAR Containment
  const alarmResult = await triggerCanaryAlarm(trips[0], { autoIsolate: true });
  if (!alarmResult.alarmId) throw new Error('Missing alarmId in alarmResult');
  if (alarmResult.verdict !== 'HIGH_FIDELITY_INTRUSION_DETECTED') throw new Error('Unexpected verdict');
  // R01 honest status: CONTAINED only when the NetworkPolicy was actually
  // applied. No cluster is reachable here, so the isolation is STAGED —
  // the old code hardcoded CONTAINED while nothing was contained.
  if (!alarmResult.soarAction) throw new Error('Expected a soarAction record');
  const expectedStatus = alarmResult.soarAction.appliedToCluster === true ? 'CONTAINED' : 'STAGED';
  if (alarmResult.soarAction.status !== expectedStatus) {
    throw new Error(`Expected soarAction status ${expectedStatus}, got ${alarmResult.soarAction.status}`);
  }
  if (alarmResult.soarAction.appliedToCluster !== false) throw new Error('No cluster is reachable here, so appliedToCluster must be false');
  console.log(`✔ Test 6 passed: triggerCanaryAlarm recorded SOAR action honestly (${alarmResult.soarAction.status}, ${alarmResult.soarAction.containmentId}).`);

  // Test 7: webhook listener honors autoIsolate:false (H7) AND requires
  // an HMAC-signed callback (R18). The old listener passed the bare
  // boolean `options.autoIsolate !== false` as the options argument, so
  // triggerCanaryAlarm always read `undefined !== false` and isolated
  // anyway — and any unauthenticated ?cid= tripped an alarm. Pin the
  // fixed path end to end: start the listener with isolation off, trip it
  // with a signed cid request, and read the persisted alarm record — it
  // must alarm with soarAction null. An unsigned request for a different
  // cid must be rejected 401 and produce no alarm.
  const { getVigilanteCanaryDir } = await import('../src/engine/config.js');
  const listener = await startCanaryWebhookListener({ autoIsolate: false });
  // R18: loopback-only by default, and the secret is returned (never logged).
  if (listener.host !== '127.0.0.1') throw new Error(`Listener must bind loopback by default, got ${listener.host}`);
  if (!listener.callbackSecret || listener.callbackSecret.length < 32) throw new Error('Listener must return a callback secret');
  const tripCid = `test-no-isolate-${Date.now().toString(36)}`;
  const signedUrl = `http://127.0.0.1:${listener.port}/?cid=${tripCid}&sig=${signCanaryCallback(listener.callbackSecret, tripCid)}`;
  try {
    const unsignedCid = `test-unsigned-${Date.now().toString(36)}`;
    const unsignedRes = await fetch(`http://127.0.0.1:${listener.port}/?cid=${unsignedCid}`);
    if (unsignedRes.status !== 401) throw new Error(`Unsigned callback must be rejected 401, got ${unsignedRes.status}`);
    const signedRes = await fetch(signedUrl);
    if (signedRes.status !== 200) throw new Error(`Signed callback must be accepted 200, got ${signedRes.status}`);
    const alarmsDir = path.join(getVigilanteCanaryDir(), 'alarms');
    let alarm = null;
    for (let i = 0; i < 50 && !alarm; i++) {
      await new Promise(r => setTimeout(r, 100));
      const files = await fs.readdir(alarmsDir).catch(() => []);
      for (const f of files) {
        if (!f.endsWith('.json')) continue;
        const rec = JSON.parse(await fs.readFile(path.join(alarmsDir, f), 'utf8'));
        if (rec.canaryId === tripCid) { alarm = rec; break; }
      }
    }
    if (!alarm) throw new Error('listener trip produced no alarm record');
    if (alarm.soarAction !== null) {
      throw new Error(`autoIsolate:false must not isolate, got soarAction: ${JSON.stringify(alarm.soarAction)}`);
    }
    const unsignedFiles = await fs.readdir(alarmsDir).catch(() => []);
    for (const f of unsignedFiles) {
      if (!f.endsWith('.json')) continue;
      const rec = JSON.parse(await fs.readFile(path.join(alarmsDir, f), 'utf8'));
      if (rec.canaryId === unsignedCid) throw new Error('Unsigned callback must not produce an alarm record');
    }
    console.log(`✔ Test 7 passed: webhook listener with autoIsolate:false alarmed on a signed callback without SOAR isolation (${alarm.alarmId}) and rejected an unsigned callback.`);
  } finally {
    listener.server.closeAllConnections?.();
    await listener.close();
  }

  // Test 8: webhook listener rate-limits per IP and caps callback bodies (R18).
  const rateListener = await startCanaryWebhookListener({ autoIsolate: false });
  try {
    const rateCid = `test-rate-${Date.now().toString(36)}`;
    const rateSig = signCanaryCallback(rateListener.callbackSecret, rateCid);
    const statuses = [];
    for (let i = 0; i < 11; i++) {
      const res = await fetch(`http://127.0.0.1:${rateListener.port}/?cid=${rateCid}&sig=${rateSig}`);
      statuses.push(res.status);
    }
    if (statuses[10] !== 429) throw new Error(`11th rapid callback must be rate-limited 429, got statuses: ${statuses.join(',')}`);
    const bigRes = await fetch(`http://127.0.0.1:${rateListener.port}/?cid=${rateCid}&sig=${rateSig}`, {
      method: 'POST',
      headers: { 'content-length': '5000' },
      body: 'x'.repeat(5000)
    });
    if (bigRes.status !== 413) throw new Error(`Oversized callback body must be rejected 413, got ${bigRes.status}`);
    console.log(`✔ Test 8 passed: webhook listener rate-limited the 11th rapid callback (429) and rejected an oversized body (413).`);
  } finally {
    rateListener.server.closeAllConnections?.();
    await rateListener.close();
  }

  console.log('🎉 ALL 8 DECEPTION MESH TESTS PASSED SUCCESSFULLY!\n');
}

runTests().catch(err => {
  console.error('❌ Deception test failure:', err);
  process.exit(1);
});
