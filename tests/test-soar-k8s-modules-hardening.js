import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

// Static regression suite for the 2026-12-21 SOAR/k8s/modules fix-all
// (AB-1/2/3/14/15/16/17/18, FG-1/2/4/9/11/16/17, NEW-3, CDE-9).
// Reads staged source/chart files only; no cluster access.
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (rel) => fs.readFile(path.join(root, rel), 'utf8');
const SRC = 'packages/vigilante_lib/src';

async function runTests() {
  console.log('🧪 Testing SOAR/k8s/modules hardening (static)...');

  // AB-14/FG-1/NEW-3: no ambient module operations, no hardcoded k3d.
  for (const mod of ['falco', 'suricata', 'zeek', 'zap', 'flamingo', 'openvas', 'redairange', 'vigil-local']) {
    const src = await read(`${SRC}/modules/${mod}/index.js`);
    assert.ok(src.includes('resolveClusterContext'), `${mod} must resolve cluster context`);
    assert.ok(!src.includes('k3d-${clusterName}'), `${mod} must not hardcode k3d context`);
    assert.ok(!src.includes('ensureNamespace(targetNamespace, { onLog })'), `${mod} must not ensureNamespace ambiently`);
    assert.ok(src.includes('getModuleHelmStatus'), `${mod} status must be Helm-release based (CDE-9)`);
    assert.ok(src.includes('uninstall incomplete'), `${mod} uninstall failures must propagate`);
  }
  console.log('✔ Test 1 passed: modules resolve context, thread provider, propagate uninstall failures.');

  // NEW-3: OpenVAS password never logged/returned by install/status.
  const openvas = await read(`${SRC}/modules/openvas/index.js`);
  assert.ok(!/onLog\([^)]*password/i.test(openvas), 'openvas must not log the password');
  assert.ok(!openvas.includes('credentials: await'), 'openvas status must not return credentials');
  assert.ok(openvas.includes('resolveOpenvasCredentials'), 'openvas credentials generated/reused');
  console.log('✔ Test 2 passed: OpenVAS credential handling.');

  // FG-2/FG-4/FG-9/FG-17 chart defaults.
  const openvasValues = await read(`${SRC}/modules/openvas/charts/openvas/values.yaml`);
  assert.match(openvasValues, /password: ""/, 'openvas admin password default empty');
  assert.match(openvasValues, /ingress:\n  enabled: false/, 'openvas ingress opt-in');
  const flamingoValues = await read(`${SRC}/modules/flamingo/charts/flamingo/values.yaml`);
  assert.match(flamingoValues, /runAsNonRoot: true/, 'flamingo runAsNonRoot');
  assert.match(flamingoValues, /automountServiceAccountToken: false/, 'flamingo automount off');
  assert.match(flamingoValues, /ingress:\n  enabled: false/, 'flamingo ingress opt-in');
  const vigilValues = await read(`${SRC}/modules/vigil-soc/charts/vigil/values.yaml`);
  assert.match(vigilValues, /jwtSecretKey: ""/, 'vigil jwt default empty');
  assert.match(vigilValues, /agentInternalToken: ""/, 'vigil agent token default empty');
  assert.match(vigilValues, /DEV_MODE: "false"/, 'vigil DEV_MODE off');
  const redaiValues = await read(`${SRC}/modules/redairange/charts/redairange/values.yaml`);
  assert.match(redaiValues, /dind:[\s\S]*?enabled: false/, 'redairange DinD opt-in');
  assert.match(redaiValues, /acknowledgePrivileged: false/, 'redairange DinD acknowledge gate');
  console.log('✔ Test 3 passed: chart defaults hardened.');

  // AB-18/FG-16 ARTEX split policies + non-root.
  const artexNp = await read(`${SRC}/modules/artex/charts/artex/templates/networkpolicy.yaml`);
  assert.ok(!artexNp.includes('namespaceSelector: {}'), 'artex console ingress must not allow all namespaces');
  assert.ok(artexNp.includes('component: postgres'), 'artex postgres policy split');
  assert.ok(artexNp.includes('ingressControllerNamespace'), 'artex console ingress restricted');
  const artexDep = await read(`${SRC}/modules/artex/charts/artex/templates/deployment.yaml`);
  assert.ok(artexDep.includes('runAsNonRoot: true'), 'artex runAsNonRoot');
  console.log('✔ Test 4 passed: ARTEX chart hardening.');

  // AB-15/AB-17/CDE-9 web route + registry.
  const route = await read('apps/web/src/app/api/modules/route.ts');
  assert.ok(route.includes('clusterProvider'), 'modules route threads provider');
  assert.ok(route.includes("status: 'Unknown'"), 'modules route Unknown on status failure');
  assert.ok(route.includes('publicErrorMessage'), 'modules route uses publicErrorMessage');
  assert.ok(!route.includes('errorMessage(err)'), 'modules route must not leak raw errors');
  const registry = await read(`${SRC}/modules/registry.js`);
  assert.ok(registry.includes('installed: null'), 'registry Unknown status');
  console.log('✔ Test 5 passed: web/registry provider + Unknown honesty.');

  console.log('🎉 ALL SOAR/K8S/MODULES HARDENING TESTS PASSED!');
}

runTests().catch((err) => {
  console.error('❌ Hardening test failed:', err);
  process.exit(1);
});
