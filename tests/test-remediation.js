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
  // B-20: a limits finding patches limits only — it must not also inject
  // a full securityContext or flag the image (that needs its own rule
  // or an explicit bundle).
  if (res1.patchedContent.includes('readOnlyRootFilesystem')) throw new Error('Limits finding must not inject securityContext');
  if (res1.description.includes('pin it manually')) throw new Error('Limits finding must not flag the :latest image');
  if (res1.patchedContent.includes('@sha256:')) throw new Error('No digest must be fabricated for the :latest image');
  if (!res1.patchedContent.includes('image: nginx:latest')) throw new Error('The :latest image must be left untouched');
  console.log('✔ Test 1 passed: limits finding patches limits only (no securityContext, no image flag, no fabricated digest).');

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
  // B-20: a root-USER finding does not also flag the base image.
  if (res2.description.includes('pin it manually')) throw new Error('Root-USER finding must not flag the :latest base image');
  console.log('✔ Test 2 passed: Dockerfile root-USER finding injects USER only (no base-image flag, no fabricated digest).');

  // Test 3: Generate Unified Diff
  const diff = generateUnifiedDiff(insecureDocker, res2.patchedContent, 'Dockerfile');
  if (!diff.includes('--- a/Dockerfile') || !diff.includes('+USER 10001:10001')) {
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

  // Test 8: B-20 — unrelated/unknown rule changes nothing; explicit bundle does all
  const unrelated = generatePatchForFinding({ ruleId: 'VIGIL-K8S-999', message: 'something else' }, insecureK8s, 'k8s');
  if (unrelated.modified || unrelated.patchedContent !== insecureK8s) throw new Error('Unknown rule must not patch');
  const bundle = generatePatchForFinding({ ruleId: 'VIGIL-K8S-999', bundle: true }, insecureK8s, 'k8s');
  if (!bundle.modified) throw new Error('Explicit bundle must patch');
  for (const needle of ['limits:', 'readOnlyRootFilesystem: true', 'privileged: false']) {
    if (!bundle.patchedContent.includes(needle)) throw new Error(`Bundle missing ${needle}`);
  }
  if (!bundle.description.includes('pin it manually')) throw new Error('Bundle must flag :latest');
  const fixesOnly = generatePatchForFinding({ ruleId: 'X', fixes: ['privileged'] },
    insecureK8s.replace('image: nginx:latest', 'image: nginx:1.27\n    securityContext: { privileged: true }'), 'k8s');
  if (!fixesOnly.modified || !fixesOnly.patchedContent.includes('privileged: false')) throw new Error('Explicit fixes list must apply');
  if (fixesOnly.patchedContent.includes('limits:')) throw new Error('Explicit fixes list must not widen scope');
  console.log('✔ Test 8 passed: unknown rule no-ops; bundle/fixes opt-ins apply exactly their scope.');

  // Test 9: B-20 — modified only on actual change; claimed state verified
  const alreadyLimited = generatePatchForFinding(
    { ruleId: 'VIGIL-K8S-005', title: 'Missing CPU/Memory Resource Limits' }, hardenedK8s, 'k8s');
  if (alreadyLimited.modified || alreadyLimited.patchedContent !== hardenedK8s) {
    throw new Error('Already-limited manifest must be untouched (comments/formatting preserved)');
  }
  if (!alreadyLimited.description.includes('already defines')) throw new Error('Description must verify existing limits');
  const digestPinned = generatePatchForFinding(
    { ruleId: 'VIGIL-K8S-003', message: 'Image uses latest tag' },
    hardenedK8s.replace('nginx:latest', 'nginx@sha256:abc123'), 'k8s');
  if (digestPinned.modified) throw new Error('Digest-pinned image must not be modified');
  if (digestPinned.description.includes('uses the mutable :latest tag')) {
    throw new Error('Description must not claim :latest for a digest-pinned image');
  }
  const notPrivileged = generatePatchForFinding({ ruleId: 'VIGIL-K8S-001', title: 'Privileged Container' }, hardenedK8s, 'k8s');
  if (notPrivileged.modified || !notPrivileged.description.includes('no container is privileged')) {
    throw new Error('Non-privileged manifest must verify clean, unmodified');
  }
  console.log('✔ Test 9 passed: no-change findings stay unmodified with verified descriptions.');

  // Test 10: B-20 — CronJob/Job/initContainers/ephemeralContainers walked
  const cronJob = `
apiVersion: batch/v1
kind: CronJob
metadata: { name: cj }
spec:
  jobTemplate:
    spec:
      template:
        spec:
          hostNetwork: true
          containers:
          - { name: main, image: 'app:1.0' }
          initContainers:
          - { name: init, image: 'app:1.0' }
          ephemeralContainers:
          - { name: dbg, image: 'app:1.0' }
          restartPolicy: Never
`;
  const cronRes = generatePatchForFinding({ ruleId: 'VIGIL-K8S-005', title: 'Missing limits' }, cronJob, 'k8s');
  if (!cronRes.modified) throw new Error('CronJob must be patched');
  if ((cronRes.patchedContent.match(/limits:/g) || []).length !== 3) {
    throw new Error('Limits must reach containers + initContainers + ephemeralContainers');
  }
  if (!cronRes.patchedContent.includes('hostNetwork: true')) throw new Error('Limits rule must not remove hostNetwork');
  const hostRes = generatePatchForFinding(
    { ruleId: 'VIGIL-K8S-003', title: 'Host Namespace Sharing Enabled (hostNetwork/hostPID)' }, cronJob, 'k8s');
  if (!hostRes.modified || hostRes.patchedContent.includes('hostNetwork')) throw new Error('Host-namespace rule must remove hostNetwork');
  if (hostRes.patchedContent.includes('limits:')) throw new Error('Host-namespace rule must not inject limits');
  const jobRes = generatePatchForFinding({ ruleId: 'PSS-PRIVILEGED-CONTAINER' },
    'apiVersion: batch/v1\nkind: Job\nspec:\n  template:\n    spec:\n      containers:\n      - { name: j, image: "app:1.0", securityContext: { privileged: true } }\n', 'k8s');
  if (!jobRes.modified || !jobRes.patchedContent.includes('privileged: false')) throw new Error('Job privileged container must be patched');
  console.log('✔ Test 10 passed: CronJob/Job and init/ephemeral containers are walked, scope stays per-rule.');

  // Test 11: B-20 — audit-canonical ids: K8S-004 escalation, K8S-002 root
  const escRes = generatePatchForFinding(
    { ruleId: 'VIGIL-K8S-004', title: 'Privilege Escalation Allowed in Container' },
    insecureK8s.replace('image: nginx:latest', 'image: nginx:1.27\n    securityContext: { allowPrivilegeEscalation: true }'), 'k8s');
  if (!escRes.patchedContent.includes('allowPrivilegeEscalation: false')) throw new Error('Escalation must be disabled');
  if (escRes.patchedContent.includes('limits:')) throw new Error('Escalation rule must not inject limits');
  const rootRes = generatePatchForFinding(
    { ruleId: 'VIGIL-K8S-002', title: 'Workload Configured to Run as Root User' },
    insecureK8s.replace('image: nginx:latest', 'image: nginx:1.27\n    securityContext: { runAsUser: 0 }'), 'k8s');
  if (!rootRes.patchedContent.includes('runAsUser: 10001') || !rootRes.patchedContent.includes('runAsNonRoot: true')) {
    throw new Error('Root container must be made non-root');
  }
  console.log('✔ Test 11 passed: audit-canonical K8S-002/K8S-004 map to root/escalation fixes.');

  // Test 12: B-20 — Dockerfile USER lands in final stage, after last USER
  const multiStage = 'FROM node:20 AS build\nUSER root\nRUN npm run build\nFROM node:20-alpine\nCOPY --from=build /app /app\nCMD ["node", "server.js"]\n';
  const msRes = generatePatchForFinding({ ruleId: 'VIGIL-DOCKER-001', title: 'Container Runs as Root User' }, multiStage, 'dockerfile');
  const msLines = msRes.patchedContent.split('\n');
  const finalFrom = msLines.findIndex(l => l.startsWith('FROM node:20-alpine'));
  const injected = msLines.findIndex(l => l === 'USER 10001:10001');
  if (!msRes.modified || injected < finalFrom) throw new Error('USER must be injected in the final stage, not the builder');
  const laterRoot = 'FROM node:20\nUSER node\nUSER root\nCMD ["node"]\n';
  const lrRes = generatePatchForFinding({ ruleId: 'VIGIL-DOCKER-001', title: 'Runs as Root' }, laterRoot, 'dockerfile');
  const lrLines = lrRes.patchedContent.split('\n');
  if (lrLines.indexOf('USER 10001:10001') < lrLines.indexOf('USER root')) {
    throw new Error('Injected USER must come after the later USER root so it wins');
  }
  const alreadyUser = generatePatchForFinding({ ruleId: 'VIGIL-DOCKER-001', title: 'Runs as Root' },
    'FROM node:20\nUSER node\nCMD ["node"]\n', 'dockerfile');
  if (alreadyUser.modified || !alreadyUser.description.includes('already runs as non-root')) {
    throw new Error('Non-root final stage must verify clean, unmodified');
  }
  const builderOnlyUser = generatePatchForFinding({ ruleId: 'VIGIL-DOCKER-001', title: 'Runs as Root' },
    'FROM node:20 AS build\nUSER node\nFROM node:20-alpine\nCMD ["node"]\n', 'dockerfile');
  if (!builderOnlyUser.modified) throw new Error('Builder-stage USER must not satisfy the final stage');
  console.log('✔ Test 12 passed: Dockerfile USER targets final stage after last USER; verified non-root no-ops.');

  // Test 13: B-53 — real diff: deletions shown, duplicates positional, name sanitized
  const realDiff = generateUnifiedDiff('a\nb\nb\nc\n', 'a\nb\nc\nd\n', 'x.yaml');
  if (!realDiff.includes('-b') || !realDiff.includes('+d')) throw new Error(`Diff must show deletions and additions: ${realDiff}`);
  if ((realDiff.match(/^-b$/gm) || []).length !== 1) throw new Error('Duplicate line deletion must be attributed once');
  const evilName = generateUnifiedDiff('a\n', 'b\n', 'x.yaml\n+injected');
  if (evilName.split('\n').some(l => l === '+injected')) throw new Error('fileName newline must not inject diff lines');
  if (!evilName.startsWith('--- a/x.yaml?+injected')) throw new Error('fileName control chars must be sanitized in header');
  console.log('✔ Test 13 passed: unified diff shows deletions, positional duplicates, sanitized header.');

  // Test 14: B-16 — symlink escape refused; backup name random + wx-created
  const outsideDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-outside-'));
  const outsideFile = path.join(outsideDir, 'secret.txt');
  await fs.writeFile(outsideFile, 'original-secret', 'utf8');
  const linkPath = path.join(tempDir, 'link.yaml');
  await fs.symlink(outsideFile, linkPath);
  let symlinkErr = null;
  try {
    await applyPatchToFile(linkPath, 'pwned', { baseDir: tempDir });
  } catch (err) { symlinkErr = err; }
  if (!symlinkErr || !symlinkErr.message.includes('escapes its base directory')) {
    throw new Error(`Symlink escape must be refused, got: ${symlinkErr}`);
  }
  if ((await fs.readFile(outsideFile, 'utf8')) !== 'original-secret') throw new Error('Symlink target outside baseDir was overwritten');
  const bakTarget = path.join(tempDir, 'bak.yaml');
  await fs.writeFile(bakTarget, 'x: 1\n', 'utf8');
  const bak1 = await applyPatchToFile(bakTarget, 'x: 2\n', { baseDir: tempDir });
  const bak2 = await applyPatchToFile(bakTarget, 'x: 3\n', { baseDir: tempDir });
  if (bak1.backupPath === bak2.backupPath) throw new Error('Backup names must be random, not timestamp-predictable');
  if (!/\.vigil-bak-[0-9a-f]{16}$/.test(bak1.backupPath)) throw new Error(`Backup name must carry random hex: ${bak1.backupPath}`);
  if ((await fs.readFile(bak1.backupPath, 'utf8')) !== 'x: 1\n') throw new Error('Backup must hold pre-patch content');
  console.log('✔ Test 14 passed: symlink escape refused, backups random-named with original content.');

  // Test 15: B-53 — PR script guards + honest commit message
  let emptyErr = null;
  try { generateRemediationPrScript([], 'fix-x'); } catch (err) { emptyErr = err; }
  if (!emptyErr) throw new Error('Empty filesModified must throw instead of emitting bare git add');
  for (const badBranch of ['-leading-dash', 'has space', 'a..b', 'a//b', 'trail/', '.hidden', 'a.lock', 'x@{y}']) {
    let branchErr = null;
    try { generateRemediationPrScript(['a.yaml'], badBranch); } catch (err) { branchErr = err; }
    if (!branchErr) throw new Error(`Invalid branch '${badBranch}' must throw`);
  }
  const honest = generateRemediationPrScript(['deploy.yaml'], 'fix-limits', { descriptions: ['Injected limits into 1 container(s).'] });
  if (!honest.includes('Injected limits into 1 container(s).')) throw new Error('Commit message must carry caller descriptions');
  if (honest.includes('readOnlyRootFilesystem')) throw new Error('Commit message must not claim hardening that was not described');
  const defaultMsg = generateRemediationPrScript(['deploy.yaml'], 'fix-limits');
  if (defaultMsg.includes('readOnlyRootFilesystem') || !defaultMsg.includes('- deploy.yaml')) {
    throw new Error('Default commit message must name files only, claim no specific fixes');
  }
  console.log('✔ Test 15 passed: PR script rejects empty files/bad branches; commit message claims only described work.');

  console.log('🎉 ALL 15 AUTO-REMEDIATION TESTS PASSED SUCCESSFULLY!\n');
}

runTests().catch(err => {
  console.error('❌ Auto-remediation test failure:', err);
  process.exit(1);
});
