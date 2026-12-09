import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {
  generatePatchForFinding,
  generateUnifiedDiff,
  applyPatchToFile,
  generateRemediationPrScript
} from '../src/engine/remediation.js';

async function runTests() {
  console.log('🧪 Testing Self-Healing Auto-Remediator ("Auto-Patch Engine")...');

  const tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-test-remediation-'));

  // Test 1: Patch Insecure Kubernetes Manifest
  const insecureK8s = `
apiVersion: v1
kind: Pod
metadata:
  name: vulnerable-webapp
spec:
  containers:
  - name: web
    image: nginx:latest
`;

  const finding1 = { ruleId: 'VIGIL-K8S-004', message: 'Container missing resource limits' };
  const res1 = generatePatchForFinding(finding1, insecureK8s, 'k8s');
  if (!res1.modified) throw new Error('Expected Kubernetes manifest to be modified');
  if (!res1.patchedContent.includes('limits:')) throw new Error('Missing injected limits in patched YAML');
  if (!res1.patchedContent.includes('readOnlyRootFilesystem: true')) throw new Error('Missing injected securityContext in patched YAML');
  // R56: no digest may be fabricated — the :latest image must stay
  // untouched and the description must name the manual pinning step.
  if (res1.patchedContent.includes('@sha256:')) throw new Error('No digest must be fabricated for the :latest image');
  if (!res1.patchedContent.includes('image: nginx:latest')) throw new Error('The :latest image must be left untouched');
  if (!res1.description.includes('pin it manually')) throw new Error('Expected an operator-action note for the :latest image');
  console.log('✔ Test 1 passed: Kubernetes manifest auto-patched (resources, securityContext; :latest flagged, no digest fabricated).');

  // Test 2: Patch Insecure Dockerfile
  const insecureDocker = `
FROM node:latest
WORKDIR /app
COPY . .
RUN npm install
CMD ["node", "server.js"]
`;

  const finding2 = { ruleId: 'VIGIL-DOCKER-003', message: 'Dockerfile runs as root' };
  const res2 = generatePatchForFinding(finding2, insecureDocker, 'dockerfile');
  if (!res2.modified) throw new Error('Expected Dockerfile to be modified');
  if (!res2.patchedContent.includes('USER 10001:10001')) throw new Error('Missing USER instruction in Dockerfile');
  // R56: the base image must not be rewritten to a fabricated digest.
  if (res2.patchedContent.includes('@sha256:')) throw new Error('No digest must be fabricated for the :latest base image');
  if (!res2.patchedContent.includes('FROM node:latest')) throw new Error('The :latest base image must be left untouched');
  if (!res2.description.includes('pin it manually')) throw new Error('Expected an operator-action note for the :latest base image');
  console.log('✔ Test 2 passed: Dockerfile auto-patched (non-root USER; :latest flagged, no digest fabricated).');

  // Test 3: Generate Unified Diff
  const diff = generateUnifiedDiff(insecureDocker, res2.patchedContent, 'Dockerfile');
  if (!diff.includes('--- a/Dockerfile') || !diff.includes('+ USER 10001:10001')) {
    throw new Error('Invalid unified diff generation');
  }
  console.log('✔ Test 3 passed: Unified diff generated successfully.');

  // Test 4: Apply Patch To Disk with Backup
  const targetFile = path.join(tempDir, 'Dockerfile');
  await fs.writeFile(targetFile, insecureDocker, 'utf8');

  const applyRes = await applyPatchToFile(targetFile, res2.patchedContent, { backup: true, baseDir: tempDir });
  if (!applyRes.applied) throw new Error('Failed to apply patch to file');
  if (applyRes.filePath !== targetFile) throw new Error(`Expected resolved target ${targetFile}, got ${applyRes.filePath}`);
  const diskContent = await fs.readFile(targetFile, 'utf8');
  if (!diskContent.includes('USER 10001:10001')) throw new Error('Patched content was not written to disk');
  const backupContent = await fs.readFile(applyRes.backupPath, 'utf8');
  if (backupContent !== insecureDocker) throw new Error('Backup content did not match original');
  console.log(`✔ Test 4 passed: Patch applied to disk with backup verified (${applyRes.backupPath}).`);

  // Test 5: Generate PR Script
  const prScript = generateRemediationPrScript([targetFile], 'fix-security-holes');
  if (!prScript.includes('BRANCH_NAME="fix-security-holes"') || !prScript.includes('git commit')) {
    throw new Error('Invalid PR shell script');
  }
  console.log('✔ Test 5 passed: Git PR shell script generated.');

  // Test 6: R56 — applyPatchToFile refuses targets outside baseDir.
  let traversalErr = null;
  try {
    await applyPatchToFile(path.join(tempDir, '..', 'escape.txt'), 'pwned', { baseDir: tempDir });
  } catch (err) {
    traversalErr = err;
  }
  if (!traversalErr || !traversalErr.message.includes('escapes its base directory')) {
    throw new Error(`Expected a base-directory escape error, got: ${traversalErr}`);
  }
  const escaped = await fs.access(path.join(os.tmpdir(), 'escape.txt')).then(() => true).catch(() => false);
  if (escaped) throw new Error('Traversal write created a file outside baseDir');
  console.log('✔ Test 6 passed: Patch target outside baseDir refused, nothing written.');

  // Test 7: R56 — a :latest-only finding is description-only: nothing
  // is rewritten and modified stays false. (The manifests carry the
  // resources/securityContext/USER the other rules would inject, so
  // only the image rule fires.)
  const hardenedK8s = `
apiVersion: v1
kind: Pod
metadata:
  name: pinned-webapp
spec:
  containers:
  - name: web
    image: nginx:latest
    resources:
      limits: { cpu: '500m', memory: '512Mi' }
      requests: { cpu: '100m', memory: '128Mi' }
    securityContext:
      privileged: false
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      runAsNonRoot: true
      runAsUser: 10001
      capabilities: { drop: ['ALL'] }
`;
  const latestOnly = generatePatchForFinding(
    { ruleId: 'VIGIL-K8S-003', message: 'Image uses latest tag' },
    hardenedK8s,
    'k8s'
  );
  if (latestOnly.modified) throw new Error(':latest-only finding must not mark the manifest modified');
  if (latestOnly.patchedContent.includes('@sha256:')) throw new Error('No digest must be fabricated for a :latest-only finding');
  if (!latestOnly.description.includes('pin it manually')) throw new Error('Expected an operator-action note for the :latest-only finding');
  const dockerLatestOnly = generatePatchForFinding(
    { ruleId: 'VIGIL-DOCKER-001', message: 'Unpinned base image' },
    'FROM node:latest\nUSER node\n',
    'dockerfile'
  );
  if (dockerLatestOnly.modified) throw new Error(':latest-only Dockerfile finding must not mark the file modified');
  if (dockerLatestOnly.patchedContent.includes('@sha256:')) throw new Error('No digest must be fabricated for a :latest-only Dockerfile finding');
  console.log('✔ Test 7 passed: :latest-only findings are description-only (no rewrite, no fabricated digest).');

  console.log('🎉 ALL 7 AUTO-REMEDIATION TESTS PASSED SUCCESSFULLY!\n');
}

runTests().catch(err => {
  console.error('❌ Auto-remediation test failure:', err);
  process.exit(1);
});
