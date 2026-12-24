import assert from 'node:assert';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { auditFileContent, generateSarifReport, runPipelineAudit } from '../src/engine/audit.js';

async function runTests() {
  console.log('🧪 Testing Shift-Left CI/CD Audit Engine (SARIF & Gate)...');

  // Test 1: Audit Insecure Kubernetes Manifest
  const insecureK8sYaml = `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: vulnerable-app
  namespace: default
spec:
  replicas: 1
  template:
    spec:
      hostNetwork: true
      hostPID: true
      containers:
        - name: app
          image: app:latest
          securityContext:
            privileged: true
            allowPrivilegeEscalation: true
            runAsUser: 0
`;

  const k8sFindings = auditFileContent('deployment.yaml', insecureK8sYaml);
  assert(Array.isArray(k8sFindings) && k8sFindings.length >= 4, 'Must identify multiple vulnerabilities');
  const privHit = k8sFindings.find(f => f.ruleId === 'VIGIL-K8S-001');
  assert(privHit && privHit.severity === 'CRITICAL', 'Must flag privileged container as CRITICAL');
  const rootHit = k8sFindings.find(f => f.ruleId === 'VIGIL-K8S-002');
  assert(rootHit && rootHit.severity === 'HIGH', 'Must flag runAsUser 0 as HIGH');
  const limitsHit = k8sFindings.find(f => f.ruleId === 'VIGIL-K8S-005');
  assert(limitsHit && limitsHit.severity === 'LOW', 'Must flag missing limits');
  console.log(`✔ Test 1 passed: Insecure K8s manifest flagged with ${k8sFindings.length} violations.`);

  // Test 2: Audit Insecure Dockerfile
  const insecureDockerfile = `
FROM node:latest
USER root
RUN apt-get update && apt-get install -y sudo curl
ADD http://example.com/binary /usr/local/bin/
RUN chmod 777 /usr/local/bin/binary
CMD ["node", "server.js"]
`;

  const dockerFindings = auditFileContent('Dockerfile', insecureDockerfile);
  assert(Array.isArray(dockerFindings) && dockerFindings.length >= 3, 'Must identify Dockerfile anti-patterns');
  const userHit = dockerFindings.find(f => f.ruleId === 'VIGIL-DOCKER-001');
  assert(userHit && userHit.severity === 'HIGH', 'Must flag USER root');
  const latestHit = dockerFindings.find(f => f.ruleId === 'VIGIL-DOCKER-003');
  assert(latestHit && latestHit.severity === 'MEDIUM', 'Must flag :latest tag');
  const addHit = dockerFindings.find(f => f.ruleId === 'VIGIL-DOCKER-005');
  assert(addHit && addHit.severity === 'MEDIUM', 'Must flag ADD with remote URL');
  console.log(`✔ Test 2 passed: Insecure Dockerfile flagged with ${dockerFindings.length} violations.`);

  // Test 3: Generate SARIF v2.1.0 Report
  const allFindings = [...k8sFindings, ...dockerFindings];
  const sarif = generateSarifReport(allFindings);
  assert(sarif.version === '2.1.0');
  assert(sarif.$schema.includes('sarif-schema-2.1.0.json'));
  assert(Array.isArray(sarif.runs) && sarif.runs.length === 1);
  const run = sarif.runs[0];
  assert(run.tool.driver.name === 'vigilante-audit');
  assert(run.results.length === allFindings.length);
  assert(run.tool.driver.rules.length > 0);
  console.log(`✔ Test 3 passed: SARIF v2.1.0 report produced with ${run.results.length} results across ${run.tool.driver.rules.length} rules.`);

  // Test 4: Run Pipeline Audit with Policy Gate
  const auditResult = await runPipelineAudit('.', { failOn: 'CRITICAL' });
  assert(typeof auditResult.filesScanned === 'number');
  assert(Array.isArray(auditResult.findings));
  assert(typeof auditResult.failed === 'boolean');
  assert(typeof auditResult.summary.CRITICAL === 'number');
  assert(typeof auditResult.summary.HIGH === 'number');
  console.log(`✔ Test 4 passed: runPipelineAudit scanned ${auditResult.filesScanned} files. Gate Failed: ${auditResult.failed}.`);

  // Test 5 (A-15): comments do not flag; spacing variants do; heuristic labeled
  const commented = auditFileContent('pod.yaml', '# privileged: true\nspec:\n  containers:\n    - name: c\n      resources:\n        limits: {cpu: "1"}\n        requests: {cpu: "0.5"}\n');
  assert.ok(!commented.some(f => f.ruleId === 'VIGIL-K8S-001'), 'commented privileged must not flag');
  const noSpace = auditFileContent('pod.yaml', 'spec:\n  securityContext:\n    privileged:true\n');
  const priv = noSpace.find(f => f.ruleId === 'VIGIL-K8S-001');
  assert.ok(priv, 'privileged:true (no space) must flag');
  assert.strictEqual(priv.heuristic, true);
  assert.strictEqual(priv.line, 3);
  const flow = auditFileContent('pod.yaml', 'securityContext: {privileged: true}\n');
  assert.ok(flow.some(f => f.ruleId === 'VIGIL-K8S-001'), 'flow-style privileged must flag');
  console.log('✔ Test 5 passed: comment stripping + spacing/flow variants + heuristic label.');

  // Test 6 (A-15): last USER wins in Dockerfile
  const overridden = auditFileContent('Dockerfile', 'FROM node:20\nUSER root\nRUN echo hi\nUSER 10001\n');
  assert.ok(!overridden.some(f => f.ruleId === 'VIGIL-DOCKER-001'), 'later non-root USER overrides root');
  const commentedUser = auditFileContent('Dockerfile', 'FROM node:20\n# USER 10001\n');
  assert.ok(commentedUser.some(f => f.ruleId === 'VIGIL-DOCKER-001'), 'commented USER does not count');
  console.log('✔ Test 6 passed: Dockerfile last-USER-wins.');

  // Test 7 (A-22): unknown failOn throws
  await assert.rejects(() => runPipelineAudit('.', { failOn: 'CRITCAL' }), /Unknown failOn/);
  console.log('✔ Test 7 passed: unknown failOn throws instead of silently gating on HIGH.');

  // Test 8 (A-15): symlink escape blocked, size cap fails closed
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vigilante-audit-a15-'));
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'vigilante-audit-outside-'));
  try {
    fs.writeFileSync(path.join(root, 'ok.yaml'), 'kind: Pod\nresources:\n  limits: {}\n  requests: {}\n');
    fs.writeFileSync(path.join(outside, 'evil.yaml'), 'securityContext:\n  privileged: true\n');
    fs.symlinkSync(path.join(outside, 'evil.yaml'), path.join(root, 'escape.yaml'));
    fs.symlinkSync(outside, path.join(root, 'escape-dir'));
    const contained = await runPipelineAudit(root, { failOn: 'CRITICAL' });
    assert.strictEqual(contained.filesScanned, 1, `only in-target file scanned, got ${contained.filesScanned}`);
    assert.ok(contained.entriesSkippedOutsideTarget >= 1, 'symlink escapes counted');
    assert.ok(!contained.findings.some(f => f.ruleId === 'VIGIL-K8S-001'), 'outside privileged manifest not scanned');

    fs.writeFileSync(path.join(root, 'big.yaml'), 'x'.repeat(5000));
    const capped = await runPipelineAudit(root, { failOn: 'CRITICAL', maxFileSizeBytes: 1024 });
    assert.strictEqual(capped.filesSkippedTooLarge, 1);
    assert.strictEqual(capped.complete, false);
    assert.strictEqual(capped.passed, false, 'incomplete scan must not pass the gate');
    console.log('✔ Test 8 passed: symlink escape contained; oversized file caps fail closed.');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }

  console.log('🎉 ALL 8 SHIFT-LEFT AUDIT TESTS PASSED SUCCESSFULLY!\n');
}

runTests().catch(err => {
  console.error('❌ Audit Engine test failed:', err);
  process.exit(1);
});
