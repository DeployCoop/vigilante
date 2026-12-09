import assert from 'node:assert';
import {
  evaluatePodSecurityStandards,
  generateKspmScorecard,
  generateKspmReport,
  saveKspmReport
} from '../src/engine/kspm.js';

async function runTests() {
  console.log('🧪 Testing Continuous Kubernetes Security Posture Management (KSPM)...');

  // Test 1: Evaluate Pod Security Standards (PSS)
  const privilegedPod = {
    name: 'privileged-debug-pod',
    namespace: 'kube-system',
    spec: {
      hostPID: true,
      containers: [
        {
          name: 'debug',
          securityContext: {
            privileged: true,
            allowPrivilegeEscalation: true
          }
        }
      ]
    }
  };

  const pssPriv = evaluatePodSecurityStandards(privilegedPod);
  assert(pssPriv.level === 'Privileged', 'Must be classified as Privileged');
  assert(pssPriv.violations.length >= 2, 'Must have multiple violations for privileged container & hostPID');
  console.log(`✔ Test 1a passed: Privileged pod identified with level [${pssPriv.level}] and ${pssPriv.violations.length} violations.`);

  const restrictedPod = {
    name: 'secure-api-pod',
    namespace: 'production',
    spec: {
      containers: [
        {
          name: 'api',
          securityContext: {
            privileged: false,
            runAsNonRoot: true,
            readOnlyRootFilesystem: true,
            allowPrivilegeEscalation: false,
            capabilities: { drop: ['ALL'] }
          },
          resources: {
            limits: { cpu: '500m', memory: '512Mi' },
            requests: { cpu: '100m', memory: '128Mi' }
          }
        }
      ]
    }
  };

  const pssRestricted = evaluatePodSecurityStandards(restrictedPod);
  assert(pssRestricted.level === 'Restricted', 'Must be classified as Restricted');
  assert(pssRestricted.violations.length === 0, 'Restricted pod must have 0 violations');
  console.log(`✔ Test 1b passed: Hardened workload identified as [${pssRestricted.level}] with 0 violations.`);

  // Test 2: Generate KSPM Scorecard (explicit live pods: the no-arg call
  // is now the UNKNOWN path, covered by Test 5, so the numeric path is
  // exercised with pods supplied directly).
  const scorecard = await generateKspmScorecard({
    pods: [
      {
        name: 'secure-api-pod',
        namespace: 'production',
        spec: {
          containers: [{
            name: 'api',
            securityContext: { privileged: false, runAsNonRoot: true, readOnlyRootFilesystem: true, allowPrivilegeEscalation: false, capabilities: { drop: ['ALL'] } }
          }]
        }
      },
      {
        name: 'privileged-debug-pod',
        namespace: 'kube-system',
        spec: {
          hostPID: true,
          containers: [{ name: 'debug', securityContext: { privileged: true, allowPrivilegeEscalation: true } }]
        }
      }
    ]
  });
  assert(scorecard && typeof scorecard.overallScore === 'number');
  assert(scorecard.overallScore >= 0 && scorecard.overallScore <= 100);
  assert(typeof scorecard.grade === 'string');
  assert(Array.isArray(scorecard.findings));
  assert(scorecard.workloadCount > 0);
  assert.strictEqual(scorecard.livePods, true, 'Explicitly supplied pods are live data');
  assert(scorecard.summary && typeof scorecard.summary.pss === 'object');
  console.log(`✔ Test 2 passed: Scorecard generated: Grade [${scorecard.grade}] (${scorecard.overallScore}/100) across ${scorecard.workloadCount} workloads.`);

  // Test 3: Generate Markdown Compliance Report
  const md = generateKspmReport(scorecard);
  assert(md.includes('# 🛡️ KUBERNETES SECURITY POSTURE MANAGEMENT (KSPM) REPORT'));
  assert(md.includes('## 1. Executive Summary & Posture Grade'));
  assert(md.includes('## 2. Pod Security Standards (PSS) Distribution'));
  assert(md.includes('## 3. CIS Kubernetes Benchmark Violations & Remediation'));
  console.log('✔ Test 3 passed: Executive KSPM Markdown report rendered.');

  // Test 4: Save & Cryptographically Sign Report
  const saved = await saveKspmReport(scorecard);
  assert(saved.reportId.startsWith('kspm-'));
  assert(saved.reportPath.endsWith('.md'));
  assert(saved.scorecard.overallScore === scorecard.overallScore);
  console.log(`✔ Test 4 passed: KSPM report signed and persisted (${saved.reportId}).`);

  // Test 5: R57 — with no live pods and no saved kube-bench audit, the
  // scorecard reports UNKNOWN with no fabricated score (not sample
  // workloads and hardcoded CIS counts). Requires the same environment
  // as the rest of this suite: no live cluster, no saved audits.
  const unknown = await generateKspmScorecard();
  assert.strictEqual(unknown.grade, 'UNKNOWN', `No-data scorecard must be UNKNOWN, got ${unknown.grade}`);
  assert.strictEqual(unknown.livePods, false);
  assert.strictEqual(unknown.cisFromAudit, false);
  assert.strictEqual(unknown.overallScore, null, 'No-data scorecard must not fabricate a score');
  assert.strictEqual(unknown.postureScore, null);
  assert.strictEqual(unknown.workloadCount, 0);
  assert.deepStrictEqual(unknown.findings, []);
  assert.strictEqual(unknown.summary.cis.pass, 0);
  assert.strictEqual(unknown.summary.cis.score, null);
  // M5: in this environment the UNKNOWN comes from a failed pod query
  // (no cluster), not from an empty one — the scorecard must say so.
  assert.strictEqual(unknown.podsQueryFailed, true, 'Failed-query scorecard must flag podsQueryFailed');
  assert.ok(typeof unknown.error === 'string' && unknown.error.length > 0, 'Failed-query scorecard must carry the error');
  const unknownMd = generateKspmReport(unknown);
  assert.ok(unknownMd.includes('[UNKNOWN]'), 'UNKNOWN report must label the grade');
  assert.ok(!unknownMd.includes('null/100'), 'UNKNOWN report must not print a null score');
  assert.ok(unknownMd.includes('Pod Query') && unknownMd.includes('FAILED'), 'Failed-query report must name the failed query');
  console.log('✔ Test 5 passed: No-data scorecard reports UNKNOWN with no fabricated score.');

  // Test 6: M5 — explicitly supplied pods never touch the cluster query,
  // so the scorecard must not claim a query failure.
  assert.strictEqual(scorecard.podsQueryFailed, false, 'Explicitly supplied pods must not report a query failure');
  console.log('✔ Test 6 passed: explicit-pod scorecard reports no query failure.');

  console.log('🎉 ALL 6 KSPM POSTURE TESTS PASSED SUCCESSFULLY!\n');
}

runTests().catch(err => {
  console.error('❌ KSPM test failed:', err);
  process.exit(1);
});
