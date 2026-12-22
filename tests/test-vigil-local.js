import assert from 'node:assert';
import path from 'node:path';
import fs from 'node:fs/promises';
import { VigilLocalModule, DEFAULT_VIGIL_LOCAL_CHART_PATH } from '../src/modules/vigil-local/index.js';
import { globalModuleRegistry } from '../src/modules/registry.js';
import { getDomainHosts } from '../src/engine/hosts.js';
import { resolveChartValuesArgs } from '../src/engine/helm.js';

console.log('🧪 Testing Vigil AI SOC Local Checkout Module (vigil-local)...');

// Test 1: Module instantiation & properties
const moduleInstance = new VigilLocalModule();
assert.strictEqual(moduleInstance.id, 'vigil-local');
assert.strictEqual(moduleInstance.name, 'Vigil AI SOC (Local Source / Dev)');
assert.strictEqual(moduleInstance.category, 'soc');
assert.deepStrictEqual(moduleInstance.dependencies, ['opensearch']);
assert.strictEqual(moduleInstance.defaultEnabled, false);
console.log('✔ Test 1 passed: VigilLocalModule initialized with correct metadata and opensearch dependency.');

// Test 2: Registry integration & dependency resolution
const registered = globalModuleRegistry.get('vigil-local');
assert.ok(registered, 'vigil-local must be registered in globalModuleRegistry');
const resolved = globalModuleRegistry.resolveModules(['vigil-local']);
assert.strictEqual(resolved.length, 2);
assert.strictEqual(resolved[0].id, 'opensearch');
assert.strictEqual(resolved[1].id, 'vigil-local');
console.log('✔ Test 2 passed: Dependency resolution orders opensearch before vigil-local.');

// Test 3: Local Helm chart path discovery & validation
const origConfiguredPath = moduleInstance.getChartPath();
const fixtureChartPath = path.resolve('src/modules/vigil-soc/charts/vigil');
await moduleInstance.setChartPath(fixtureChartPath);

const configuredPath = moduleInstance.getChartPath();
assert.ok(typeof configuredPath === 'string' && configuredPath.length > 0);
const resolvedPath = await moduleInstance.resolveLocalChartPath();
assert.strictEqual(resolvedPath, path.resolve(configuredPath));
const chartYamlStats = await fs.stat(path.join(resolvedPath, 'Chart.yaml'));
assert.ok(chartYamlStats.isFile(), 'Chart.yaml must exist at local checkout');
assert.ok(moduleInstance.description.includes(configuredPath), 'Module description should include configured chart path');

// Test 3b: setChartPath updates configuration and validation
const testSetRes = await moduleInstance.setChartPath(fixtureChartPath);
assert.strictEqual(testSetRes.path, fixtureChartPath);
assert.strictEqual(testSetRes.exists, true);
assert.strictEqual(moduleInstance.getChartPath(), fixtureChartPath);
// Restore original
await moduleInstance.setChartPath(origConfiguredPath);
console.log(`✔ Test 3 passed: Verified local Helm chart path getter/setter and validation at '${resolvedPath}'.`);

// Test 4: Domain hosts mapping
const domainHosts = getDomainHosts({ domain: 'vigilante.local' });
assert.ok(domainHosts.includes('vigil-local.vigilante.local'), 'getDomainHosts must include vigil-local.vigilante.local');
console.log('✔ Test 4 passed: Local domain resolution includes vigil-local.vigilante.local.');

// Test 5: Endpoints mapping
const endpoints = await moduleInstance.getEndpoints({ domain: 'vigilante.local', namespace: 'tenant-test' });
assert.strictEqual(endpoints.length, 2);
assert.strictEqual(endpoints[0].url, 'https://tenant-test-vigil-local.vigilante.local');
assert.strictEqual(endpoints[1].url, 'http://vigil-backend.tenant-test.svc.cluster.local:6987');
console.log('✔ Test 5 passed: Endpoints correctly reflect parameterized namespace and domain.');

// Test 6: Helm values resolution
const defaultValuesPath = path.resolve('src/modules/vigil-local/values/vigil.yaml');
const valuesArgs = await resolveChartValuesArgs({
  moduleId: 'vigil-local',
  chartName: 'vigil',
  defaultValuesPath,
  domain: 'vigilante.local',
  tlsSecretName: 'vigil-local-tls',
  namespace: 'vigil-local'
});
assert.ok(valuesArgs.length >= 2, 'resolveChartValuesArgs must produce Helm -f flags');
assert.strictEqual(valuesArgs[0], '-f');
console.log('✔ Test 6 passed: resolveChartValuesArgs successfully templated vigil-local values.');

// Test 7: Status method structure.
// CDE-9 honest contract: installed is boolean when the cluster state is
// known, null when Unknown (cluster unreachable / context unresolved) —
// never a fabricated false/'Not Installed' for an unreachable cluster.
const statusResult = await moduleInstance.status({ domain: 'vigilante.local', clusterName: 'vigilante-dev' });
assert.strictEqual(statusResult.id, 'vigil-local');
assert.strictEqual(statusResult.name, 'Vigil AI SOC (Local Source / Dev)');
assert.ok(typeof statusResult.installed === 'boolean' || statusResult.installed === null,
  `installed must be boolean or null (Unknown), got ${statusResult.installed}`);
if (statusResult.installed === null) {
  assert.strictEqual(statusResult.reachable, false);
  assert.strictEqual(statusResult.status, 'Unknown (cluster unreachable or context unresolved)');
}
assert.ok(Array.isArray(statusResult.endpoints));
console.log('✔ Test 7 passed: status() returned standard module health structure (installed boolean|null).');

console.log('\n🎉 All Vigil Local Checkout Module (vigil-local) tests passed successfully!\n');
