import assert from 'node:assert';
import {
  MITRE_TACTICS,
  CORE_TECHNIQUES,
  generateMitreCoverageMatrix,
  generateMitreMarkdownReport,
  saveMitreReport
} from '../src/engine/mitre.js';

async function runTests() {
  console.log('🧪 Testing MITRE ATT&CK® Matrix & Coverage Gap Engine...');

  // Test 1: Tactics and Techniques catalog
  assert(Array.isArray(MITRE_TACTICS) && MITRE_TACTICS.length === 14, 'Must have 14 Enterprise Tactics');
  assert(Array.isArray(CORE_TECHNIQUES) && CORE_TECHNIQUES.length >= 10, 'Must have core techniques list');
  console.log('✔ Test 1 passed: MITRE Tactics and Core Techniques catalog validated.');

  // Test 2: Generate Coverage Matrix
  const matrixReport = generateMitreCoverageMatrix();
  assert(matrixReport.totalTechniques > 0);
  assert(typeof matrixReport.coveragePercent === 'number');
  assert(matrixReport.coveragePercent >= 0 && matrixReport.coveragePercent <= 100);
  assert(Array.isArray(matrixReport.matrix));
  assert(matrixReport.tacticBreakdown && typeof matrixReport.tacticBreakdown === 'object');
  console.log(`✔ Test 2 passed: generateMitreCoverageMatrix calculated ${matrixReport.coveragePercent}% coverage across ${matrixReport.totalTechniques} techniques.`);

  // Test 3: Generate Markdown Report
  const md = generateMitreMarkdownReport(matrixReport);
  assert(md.includes('# 🛡️ MITRE ATT&CK® Detection & Simulation Coverage Report'));
  assert(md.includes('| Tactic | FULL / Total | FULL % | PARTIAL |'));
  assert(md.includes('Sensors (registered/available; running unverified unless noted)'));
  assert(md.includes('FULL Coverage'));
  console.log('✔ Test 3 passed: generateMitreMarkdownReport generated GitHub Flavored Markdown report.');

  // Test 4: Save MITRE Report
  const saved = await saveMitreReport();
  assert(saved.reportId.startsWith('mitre-'));
  assert(saved.markdown.length > 0);
  assert(saved.matrix.totalTechniques > 0);
  console.log(`✔ Test 4 passed: saveMitreReport persisted and signed report ID: ${saved.reportId}.`);

  // Test 5 (A-11): FULL counted separately from PARTIAL; scanners only
  // when available; registered != running.
  const noneAvailable = generateMitreCoverageMatrix({ registeredModuleNames: [], availableScanners: [] });
  assert.strictEqual(noneAvailable.fullTechniques, 0, 'no sensors => no FULL coverage');
  assert.strictEqual(noneAvailable.coveragePercent, 0, 'headline percent is FULL only');
  assert.strictEqual(noneAvailable.coveredTechniques, 0);
  assert.ok(noneAvailable.matrix.every(m => m.sensors.length === 0), 'scanners not added unconditionally');
  assert.strictEqual(noneAvailable.scannerAvailability.Nuclei, false);
  assert.strictEqual(
    noneAvailable.fullTechniques + noneAvailable.partialTechniques + noneAvailable.gapTechniques,
    noneAvailable.totalTechniques
  );
  assert.ok(noneAvailable.partialOrFullPercent >= noneAvailable.coveragePercent);

  const withScanner = generateMitreCoverageMatrix({ registeredModuleNames: [], availableScanners: ['Nuclei'] });
  const t1190 = withScanner.matrix.find(m => m.id === 'T1190');
  assert.ok(t1190.sensors.includes('Nuclei'), 'declared-available scanner counts');
  assert.ok(t1190.sensorDetails[0].state.includes('available on PATH'));

  const registeredOnly = generateMitreCoverageMatrix({ registeredModuleNames: ['falco'], availableScanners: [] });
  const falcoTech = registeredOnly.matrix.find(m => m.sensorDetails.some(s => s.name === 'Falco'));
  assert.ok(falcoTech, 'registered module maps as sensor');
  assert.ok(falcoTech.sensorDetails.find(s => s.name === 'Falco').state.includes('registered (running not verified)'));
  const running = generateMitreCoverageMatrix({ registeredModuleNames: ['falco'], runningModules: ['falco'], availableScanners: [] });
  const runningTech = running.matrix.find(m => m.sensorDetails.some(s => s.name === 'Falco'));
  assert.strictEqual(runningTech.sensorDetails.find(s => s.name === 'Falco').state, 'running');
  console.log('✔ Test 5 passed: FULL/PARTIAL counted separately, scanners availability-checked, registered vs running labeled.');

  console.log('🎉 ALL 5 MITRE ATT&CK TESTS PASSED SUCCESSFULLY!\n');
}

runTests().catch(err => {
  console.error('❌ MITRE Engine test failed:', err);
  process.exit(1);
});
