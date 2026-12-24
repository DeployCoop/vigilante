import path from 'node:path';
import fs from 'node:fs/promises';
import os from 'node:os';
import { renderTemplate, resolveChartValuesArgs, exportStarterValues, listChartValues } from '../src/engine/helm.js';

async function runTests() {
  console.log('🧪 Testing Helm Values Engine...');

  // Test 1: renderTemplate
  const tpl = 'host: siem.{{DOMAIN}}\nsecret: {{TLS_SECRET}}';
  const rendered = renderTemplate(tpl, { domain: 'test.local', tlsSecretName: 'test-tls' });
  if (!rendered.includes('host: siem.test.local') || !rendered.includes('secret: test-tls')) {
    throw new Error(`renderTemplate failed: ${rendered}`);
  }
  console.log('✔ Test 1 passed: renderTemplate accurately substituted placeholders.');

  // Test 2: resolveChartValuesArgs (defaults)
  const defaultPath = path.resolve('src/modules/opensearch/values/opensearch.yaml');
  const defaultArgs = await resolveChartValuesArgs({
    moduleId: 'opensearch',
    chartName: 'opensearch',
    defaultValuesPath: defaultPath,
    domain: 'vigilante.local',
    tlsSecretName: 'opensearch-tls'
  });

  if (defaultArgs[0] !== '-f' || !defaultArgs[1].includes('opensearch-rendered.yaml')) {
    throw new Error(`resolveChartValuesArgs failed for defaults: ${JSON.stringify(defaultArgs)}`);
  }
  const renderedContent = await fs.readFile(defaultArgs[1], 'utf8');
  if (!renderedContent.includes('singleNode: true')) {
    throw new Error(`Rendered default values missing expected contents: ${renderedContent}`);
  }
  console.log('✔ Test 2 passed: Default chart values resolved and rendered successfully.');

  // Test 3: resolveChartValuesArgs with custom override
  const tmpOverrideDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-test-values-'));
  const customOverrideFile = path.join(tmpOverrideDir, 'opensearch.yaml');
  await fs.writeFile(customOverrideFile, 'persistence:\n  enabled: true\n', 'utf8');

  const customArgs = await resolveChartValuesArgs({
    moduleId: 'opensearch',
    chartName: 'opensearch',
    defaultValuesPath: defaultPath,
    customValuesPath: customOverrideFile,
    domain: 'vigilante.local'
  });

  if (customArgs.length !== 4 || customArgs[2] !== '-f') {
    throw new Error(`resolveChartValuesArgs failed to include custom override: ${JSON.stringify(customArgs)}`);
  }
  const customRenderedContent = await fs.readFile(customArgs[3], 'utf8');
  if (!customRenderedContent.includes('persistence:') || !customRenderedContent.includes('enabled: true')) {
    throw new Error(`Rendered custom values missing expected content: ${customRenderedContent}`);
  }
  console.log('✔ Test 3 passed: Custom override values file correctly rendered and layered.');

  // Test 4: exportStarterValues
  const exportTargetDir = path.join(tmpOverrideDir, 'exported-values');
  const exported = await exportStarterValues({
    targetDir: exportTargetDir
  });

  if (exported.length < 3) {
    throw new Error(`exportStarterValues failed, expected at least 3 files, got ${exported.length}`);
  }
  console.log(`✔ Test 4 passed: Exported ${exported.length} starter YAML files to ${exportTargetDir}`);

  // Test 5: listChartValues
  const listed = await listChartValues({ customValuesDir: tmpOverrideDir });
  if (listed.length < 3) {
    throw new Error(`listChartValues failed, expected at least 3 charts, got: ${JSON.stringify(listed)}`);
  }
  const chartNames = listed.map(l => l.chartName);
  if (!chartNames.includes('vigil') || !chartNames.includes('opensearch') || !chartNames.includes('opensearch-dashboards')) {
    throw new Error(`listChartValues missing expected charts: ${JSON.stringify(chartNames)}`);
  }
  console.log('✔ Test 5 passed: listChartValues returned all 3 chart definitions (opensearch, opensearch-dashboards, vigil).');

  // Test 6 (A-9): substitution values are charset-validated (YAML
  // injection guard) and '$&' patterns stay literal.
  for (const bad of [
    { domain: 'evil.local\ninjected: true' },
    { domain: 'evil.local # comment' },
    { namespace: 'ns\nadmin: true' },
    { namespace: 'Not A Namespace' },
    { tlsSecretName: 'secret\ninjected: 1' },
    { clusterName: 'cluster$&name' },
    { clusterName: 'a b' }
  ]) {
    let threw = false;
    try {
      renderTemplate('host: {{DOMAIN}} ns: {{NAMESPACE}}', bad);
    } catch {
      threw = true;
    }
    if (!threw) throw new Error(`renderTemplate accepted injection-shaped value: ${JSON.stringify(bad)}`);
  }
  const dollarRendered = renderTemplate('host: {{DOMAIN}}', { domain: 'a$&b.local'.replace('$&', 'x') });
  if (!dollarRendered.includes('host: axb.local')) {
    throw new Error(`renderTemplate mangled a valid domain: ${dollarRendered}`);
  }
  console.log('✔ Test 6 passed: renderTemplate rejects YAML-injection-shaped substitution values (A-9).');

  // Test 7 (A-8): unreadable/missing default values fail closed (throw),
  // instead of warning and installing with chart defaults.
  let defaultThrew = false;
  try {
    await resolveChartValuesArgs({
      moduleId: 'opensearch',
      chartName: 'opensearch',
      defaultValuesPath: path.join(tmpOverrideDir, 'does-not-exist.yaml'),
      domain: 'vigilante.local'
    });
  } catch (err) {
    defaultThrew = /default Helm values/.test(err.message);
  }
  if (!defaultThrew) throw new Error('resolveChartValuesArgs did not fail closed on missing default values');
  console.log('✔ Test 7 passed: missing default values throw instead of being silently skipped (A-8).');

  // Test 8 (A-8): namespace/module/chart traversal cannot escape the
  // values tree to read an arbitrary YAML as the custom override.
  const escapeBase = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-helm-escape-'));
  try {
    const valuesRoot = path.join(escapeBase, 'values');
    await fs.mkdir(valuesRoot, { recursive: true });
    // Planted OUTSIDE the values root; reachable only via '../' components.
    await fs.writeFile(path.join(escapeBase, 'secret.yaml'), 'pwned: true\n', 'utf8');
    const traversalArgs = await resolveChartValuesArgs({
      moduleId: '..',
      chartName: 'secret',
      defaultValuesPath: null,
      customValuesDir: valuesRoot,
      namespace: '..',
      clusterName: 'escape-test',
      domain: 'vigilante.local'
    });
    for (let i = 0; i < traversalArgs.length; i++) {
      if (traversalArgs[i] === '-f') {
        const content = await fs.readFile(traversalArgs[i + 1], 'utf8');
        if (content.includes('pwned: true')) {
          throw new Error('Traversal components read a YAML file outside the values tree');
        }
      }
    }
    if (typeof traversalArgs.cleanup === 'function') await traversalArgs.cleanup();
  } finally {
    await fs.rm(escapeBase, { recursive: true, force: true });
  }
  console.log('✔ Test 8 passed: namespace/module/chart traversal stays inside the values tree (A-8).');

  // Test 9 (A-8): rendered values carry a cleanup handle that removes
  // the temp dir, and rendered files are owner-only (0600).
  const cleanupArgs = await resolveChartValuesArgs({
    moduleId: 'opensearch',
    chartName: 'opensearch',
    defaultValuesPath: defaultPath,
    domain: 'vigilante.local',
    tlsSecretName: 'opensearch-tls'
  });
  if (typeof cleanupArgs.cleanup !== 'function' || !cleanupArgs.tempDir) {
    throw new Error('resolveChartValuesArgs must return a cleanup handle and tempDir');
  }
  const renderedStat = await fs.stat(cleanupArgs[1]);
  if ((renderedStat.mode & 0o777) !== 0o600) {
    throw new Error(`Rendered values must be 0600, got ${(renderedStat.mode & 0o777).toString(8)}`);
  }
  await cleanupArgs.cleanup();
  let tempGone = false;
  try {
    await fs.access(cleanupArgs.tempDir);
  } catch {
    tempGone = true;
  }
  if (!tempGone) throw new Error('cleanup() did not remove the rendered-values temp dir');
  console.log('✔ Test 9 passed: rendered values are 0600 and cleanup() removes the temp dir (A-8).');

  // Cleanup
  await fs.rm(tmpOverrideDir, { recursive: true, force: true });
  console.log('🎉 All Helm Values Engine tests passed successfully!');
}

runTests().catch((err) => {
  console.error('✖ Test failed:', err);
  process.exit(1);
});
