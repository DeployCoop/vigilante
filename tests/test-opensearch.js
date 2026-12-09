import assert from 'node:assert';
import path from 'node:path';
import os from 'node:os';
import fs from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { load as yamlLoad } from 'js-yaml';
import {
  OpenSearchModule,
  OPENSEARCH_CHART_VERSION,
  OPENSEARCH_DASHBOARDS_CHART_VERSION,
  resolveOpenSearchAdminPassword,
  getOpenSearchAdminPasswordFile
} from '../src/modules/opensearch/index.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const rootDir = path.resolve(__dirname, '..');

async function runTests() {
  console.log('🧪 Testing OpenSearch SIEM Module (opensearch)...');

  // Test 1: R44 — pinned upstream chart versions.
  assert.strictEqual(OPENSEARCH_CHART_VERSION, '3.11.0');
  assert.strictEqual(OPENSEARCH_DASHBOARDS_CHART_VERSION, '3.10.0');
  console.log('✔ Test 1 passed: Upstream chart versions pinned (opensearch 3.11.0, dashboards 3.10.0).');

  // Test 2: R04 — core values enable security + persistence and carry
  // no hardcoded admin password.
  const coreValues = yamlLoad(await fs.readFile(
    path.join(rootDir, 'src', 'modules', 'opensearch', 'values', 'opensearch.yaml'), 'utf8'
  ));
  assert.strictEqual(coreValues.securityConfig.enabled, true, 'securityConfig must be enabled');
  assert.strictEqual(coreValues.persistence.enabled, true, 'persistence must be enabled');
  const coreRaw = await fs.readFile(
    path.join(rootDir, 'src', 'modules', 'opensearch', 'values', 'opensearch.yaml'), 'utf8'
  );
  // (The file's comment names the env var to explain its absence — check
  // the parsed values, not the raw text, for an actual entry.)
  assert.ok(!(coreValues.extraEnvs || []).some((e) => e.name === 'OPENSEARCH_INITIAL_ADMIN_PASSWORD'), 'Core values must not set an admin password');
  assert.ok(!coreRaw.includes('Admin123456!'), 'Core values must not contain the published password');
  const coreEnvs = Object.fromEntries((coreValues.extraEnvs || []).map((e) => [e.name, e.value]));
  assert.strictEqual(coreEnvs.DISABLE_SECURITY_PLUGIN, 'false');
  assert.strictEqual(coreEnvs.DISABLE_INSTALL_DEMO_CONFIG, 'false');
  console.log('✔ Test 2 passed: Core values enable security + persistence with no hardcoded admin password.');

  // Test 3: R04 — dashboards values use https, security on, and carry
  // no dead opensearch_security key.
  const dashValues = yamlLoad(await fs.readFile(
    path.join(rootDir, 'src', 'modules', 'opensearch', 'values', 'opensearch-dashboards.yaml'), 'utf8'
  ));
  assert.strictEqual(dashValues.opensearchHosts, 'https://opensearch-cluster-master:9200');
  assert.strictEqual(dashValues.opensearch_security, undefined, 'opensearch_security is not an upstream chart key');
  const dashRaw = await fs.readFile(
    path.join(rootDir, 'src', 'modules', 'opensearch', 'values', 'opensearch-dashboards.yaml'), 'utf8'
  );
  assert.ok(!dashRaw.includes('DISABLE_SECURITY_DASHBOARDS_PLUGIN') || dashValues.extraEnvs.some((e) => e.name === 'DISABLE_SECURITY_DASHBOARDS_PLUGIN' && e.value === 'false'));
  const dashEnvs = Object.fromEntries((dashValues.extraEnvs || []).map((e) => [e.name, e.value]));
  assert.strictEqual(dashEnvs.DISABLE_SECURITY_DASHBOARDS_PLUGIN, 'false');
  assert.strictEqual(dashEnvs.DISABLE_SECURITY_PLUGIN, 'false');
  console.log('✔ Test 3 passed: Dashboards values use https with the security plugins on.');

  // Test 4: R04 — the admin password is generated once (strong: upper +
  // lower + digit + special), persisted 0600, and reused.
  const tempXdg = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-test-opensearch-pw-'));
  const oldXdg = process.env.XDG_CONFIG_HOME;
  process.env.XDG_CONFIG_HOME = tempXdg;
  try {
    const pw1 = await resolveOpenSearchAdminPassword();
    assert.ok(pw1.length >= 8, 'Admin password must be at least 8 chars');
    assert.ok(/[A-Z]/.test(pw1), 'Admin password must contain an uppercase letter');
    assert.ok(/[a-z]/.test(pw1), 'Admin password must contain a lowercase letter');
    assert.ok(/[0-9]/.test(pw1), 'Admin password must contain a digit');
    assert.ok(/[^A-Za-z0-9]/.test(pw1), 'Admin password must contain a special character');
    const pwFile = getOpenSearchAdminPasswordFile();
    const stat = await fs.stat(pwFile);
    assert.strictEqual(stat.mode & 0o777, 0o600, `Admin password file must be 0600, got ${(stat.mode & 0o777).toString(8)}`);
    const pw2 = await resolveOpenSearchAdminPassword();
    assert.strictEqual(pw2, pw1, 'Second resolve must return the persisted password');
  } finally {
    if (oldXdg === undefined) delete process.env.XDG_CONFIG_HOME; else process.env.XDG_CONFIG_HOME = oldXdg;
    await fs.rm(tempXdg, { recursive: true, force: true });
  }
  console.log('✔ Test 4 passed: Admin password generated once (strong), persisted 0600, and reused.');

  // Test 5: R04 — the internal REST API endpoint is https now that
  // the security plugin is on.
  const module = new OpenSearchModule();
  const endpoints = await module.getEndpoints({ domain: 'vigilante.local', namespace: 'opensearch' });
  const api = endpoints.find((e) => e.name.includes('REST API'));
  assert.ok(api, 'REST API endpoint must exist');
  assert.ok(api.url.startsWith('https://opensearch-cluster-master.'), `REST API must be https, got: ${api.url}`);
  console.log('✔ Test 5 passed: Internal REST API endpoint is https.');

  console.log('\n🎉 All OpenSearch SIEM Module tests passed successfully!\n');
}

runTests().catch((err) => {
  console.error('✖ Test suite failed:', err);
  process.exit(1);
});
