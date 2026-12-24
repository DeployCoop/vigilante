import {
  buildAttackGraphFromBloodhound,
  simulateDynamicAttackChain,
  calculateAdversaryResilienceScore,
  generateAdversaryReport
} from '../src/engine/adversary.js';
import { listActiveContainments } from '../src/engine/soar.js';

async function runTests() {
  console.log('🧪 Testing Autonomous Dynamic Red Team Adversary Engine...');

  // Mock BloodHound Graph data
  const mockBloodhoundData = {
    nodes: [
      { id: 'pod-frontend', type: 'Pod', label: 'frontend-nginx', compromised: true },
      { id: 'sa-frontend', type: 'ServiceAccount', label: 'frontend-sa' },
      { id: 'role-dev', type: 'Role', label: 'developer-role' },
      { id: 'sa-cicd', type: 'ServiceAccount', label: 'cicd-runner' },
      { id: 'cluster-admin', type: 'ClusterRole', label: 'cluster-admin', isHVT: true }
    ],
    edges: [
      { source: 'pod-frontend', target: 'sa-frontend', relationship: 'HasRole' },
      { source: 'sa-frontend', target: 'role-dev', relationship: 'MemberOf' },
      { source: 'role-dev', target: 'sa-cicd', relationship: 'CanImpersonate' },
      { source: 'sa-cicd', target: 'cluster-admin', relationship: 'ClusterAdminBinding' }
    ]
  };

  // Test 1: Graph BFS & Shortest Path Discovery
  const paths = buildAttackGraphFromBloodhound(mockBloodhoundData, 'cluster-admin');
  if (paths.length === 0) throw new Error('Failed to discover attack paths from BloodHound graph');
  const primaryPath = paths[0];
  if (primaryPath.hopCount !== 4) {
    throw new Error(`Expected 4 hops to cluster-admin, got: ${primaryPath.hopCount}`);
  }
  console.log(`✔ Test 1 passed: Discovered shortest attack path (${primaryPath.hopCount} hops) from ${primaryPath.startId} to ${primaryPath.targetId}.`);

  // Test 2: Modeled adversary emulation & staged SOAR containment.
  // INTENTIONAL BEHAVIOUR CHANGE (A-2 honesty): staging (apply:false) is
  // not containment — contained must be false, status STAGED, and the
  // result marked synthetic/runner:'none'. Previously this asserted
  // contained:true/BLOCKED for a staged record.
  const simResult = await simulateDynamicAttackChain(primaryPath, { detectionStep: 2, autoContain: true });
  if (simResult.synthetic !== true || simResult.runner !== 'none') throw new Error('Simulation must be marked synthetic with runner none');
  if (simResult.contained) throw new Error('Staged containment must not claim contained');
  if (simResult.containmentStatus !== 'STAGED') throw new Error(`Expected STAGED containment, got: ${simResult.containmentStatus}`);
  if (simResult.modeledDetectionStep !== 2) throw new Error(`Expected modeled detection at step 2, got: ${simResult.modeledDetectionStep}`);
  if (simResult.containmentStep !== null) throw new Error('containmentStep must be null until containment is actually applied');
  if (!simResult.containmentActionId) throw new Error('Expected staged SOAR containment action ID');
  if (simResult.timeline.some(step => step.status === 'BLOCKED_BY_SOAR')) throw new Error('No step may claim BLOCKED_BY_SOAR for staged containment');
  console.log(`✔ Test 2 passed: Adversary simulation modeled (${simResult.simulationId}) - modeled detection at step ${simResult.modeledDetectionStep}, containment STAGED not applied.`);

  // Test 3: Resilience Scorecard
  const scorecard = calculateAdversaryResilienceScore(simResult);
  if (scorecard.grade !== 'A+' && scorecard.grade !== 'A') {
    throw new Error(`Expected grade A or A+, got: ${scorecard.grade}`);
  }
  if (scorecard.verdict !== 'MODELED_DETECTION_CONTAINMENT_STAGED_NOT_APPLIED') {
    throw new Error(`Expected staged verdict, got: ${scorecard.verdict}`);
  }
  if (scorecard.synthetic !== true || scorecard.runner !== 'none' || scorecard.mttdModeled !== true || scorecard.mttrModeled !== true) {
    throw new Error('Scorecard must mark synthetic/runner and modeled MTTD/MTTR');
  }
  if (scorecard.modeledMttdSec !== scorecard.mttdSec || scorecard.modeledMttrSec !== scorecard.mttrSec) {
    throw new Error('Modeled MTTD/MTTR fields must carry the labeled values');
  }
  console.log(`✔ Test 3 passed: Scorecard generated: Grade [${scorecard.grade}] (${scorecard.score}/100), modeled MTTD: ${scorecard.modeledMttdSec}s, modeled MTTR: ${scorecard.modeledMttrSec}s.`);

  // Test 4: Executive Markdown Report Rendering
  const report = generateAdversaryReport(simResult, scorecard);
  if (!report.includes('Autonomous Dynamic Red Team Adversary Report') || !report.includes('Synthetic simulation')) {
    throw new Error('Markdown report missing synthetic marking');
  }
  if (report.includes('BLOCKED BY SOAR')) throw new Error('Report must not claim BLOCKED for staged containment');
  if (!report.includes('STAGED, not applied') || !report.includes('modeled — not measured')) {
    throw new Error('Report must label staged containment and modeled MTTD/MTTR');
  }
  console.log('✔ Test 4 passed: Generated synthetic-labeled wargame Markdown report.');

  // Test 5 (A-2 regression): autoContain:false is not contained/blocked.
  const noContain = await simulateDynamicAttackChain(primaryPath, { detectionStep: 2, autoContain: false });
  if (noContain.contained || noContain.containmentStatus !== 'NOT_REQUESTED' || noContain.containmentActionId) {
    throw new Error(`autoContain:false must not contain: ${JSON.stringify(noContain)}`);
  }
  if (noContain.timeline.at(-1).status !== 'MODELED_DETECTED_NO_CONTAINMENT') {
    throw new Error('autoContain:false step must be MODELED_DETECTED_NO_CONTAINMENT');
  }
  console.log('✔ Test 5 passed: autoContain:false reports modeled detection with no containment.');

  // Test 6 (A-2 regression): malformed hops/options throw instead of a
  // silent 0-hop run; the old MCP positional-arg shape is rejected.
  for (const [label, fn] of [
    ['missing hops', () => simulateDynamicAttackChain({ targetId: 'x' })],
    ['hops not array', () => simulateDynamicAttackChain({ hops: 'nope' })],
    ['hop missing from', () => simulateDynamicAttackChain({ hops: [{ step: 1, to: 'y' }] })],
    ['hop bad step', () => simulateDynamicAttackChain({ hops: [{ step: 0, from: 'a', to: 'b' }] })],
    ['string options (old MCP shape)', () => simulateDynamicAttackChain(primaryPath, 'cluster-admin')],
    ['non-boolean autoContain', () => simulateDynamicAttackChain(primaryPath, { autoContain: 'yes' })]
  ]) {
    let threw = false;
    try { await fn(); } catch { threw = true; }
    if (!threw) throw new Error(`Expected throw for ${label}`);
  }
  console.log('✔ Test 6 passed: malformed hops/options fail closed.');

  // Test 7 (A-2 regression): pod-hop staging without a cluster binding
  // fails honestly instead of claiming containment.
  const podPath = { targetId: 'cluster-admin', hops: [
    { step: 1, from: 'pod-frontend', to: 'sa-frontend', relationship: 'HasRole', mitreTechnique: 'T1078.003' }
  ]};
  const podSim = await simulateDynamicAttackChain(podPath, { detectionStep: 1, autoContain: true });
  if (podSim.contained || podSim.containmentStatus !== 'FAILED' || !podSim.containmentError) {
    throw new Error(`Unbound pod staging must report FAILED, got: ${JSON.stringify(podSim)}`);
  }
  console.log('✔ Test 7 passed: failed containment staging is reported, not claimed as blocked.');

  console.log('🎉 ALL 7 DYNAMIC ADVERSARY TESTS PASSED SUCCESSFULLY!\n');
}

runTests().catch(err => {
  console.error('❌ Dynamic Adversary test failure:', err);
  process.exit(1);
});
