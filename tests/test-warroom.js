import assert from 'node:assert';
import {
  conveneIncidentWarRoom,
  calculateConsensusScore,
  conductAgentDebateRound,
  generateWarRoomTranscript,
  WARROOM_ROLES
} from '../src/engine/warroom.js';

console.log('🧪 Testing Autonomous Multi-Agent Incident War Room & Consensus Debate...');

// Test 1: calculateConsensusScore calculation with unanimous opinions
const unanimousOpinions = [
  { role: WARROOM_ROLES.FORENSICS, verdict: 'CONTAIN', confidence: 90 },
  { role: WARROOM_ROLES.THREAT_INTEL, verdict: 'CONTAIN', confidence: 85 },
  { role: WARROOM_ROLES.SRE_RELIABILITY, verdict: 'CONTAIN', confidence: 80 }
];

const unanimousRes = calculateConsensusScore(unanimousOpinions, 75);
assert.strictEqual(unanimousRes.consensusScore, 100);
assert.strictEqual(unanimousRes.quorumApproved, true);
assert.strictEqual(unanimousRes.dissentingCount, 0);
assert.strictEqual(unanimousRes.finalVerdict, 'CONTAIN');
console.log('✔ Test 1 passed: calculateConsensusScore accurately evaluated unanimous consensus (100%).');

// Test 2: calculateConsensusScore with dissenting opinion
const dissentingOpinions = [
  { role: WARROOM_ROLES.FORENSICS, verdict: 'CONTAIN', confidence: 80 },
  { role: WARROOM_ROLES.THREAT_INTEL, verdict: 'INVESTIGATE', confidence: 80, rationale: 'Low IoC certainty' },
  { role: WARROOM_ROLES.SRE_RELIABILITY, verdict: 'MONITOR', confidence: 80, rationale: 'Production revenue risk' }
];

const dissentRes = calculateConsensusScore(dissentingOpinions, 75);
assert.ok(dissentRes.consensusScore < 75, `Expected score < 75%, got ${dissentRes.consensusScore}%`);
assert.strictEqual(dissentRes.quorumApproved, false);
assert.strictEqual(dissentRes.dissentingCount, 2);
assert.strictEqual(dissentRes.finalVerdict, 'INVESTIGATE');
console.log(`✔ Test 2 passed: calculateConsensusScore rejected containment when quorum not reached (Score: ${dissentRes.consensusScore}%).`);

// Test 3: conveneIncidentWarRoom execution on critical threat
const criticalIncident = {
  pod: 'api-server-7bc9-44x',
  severity: 'CRITICAL',
  mitreTechnique: 'T1059.004',
  isC2: true,
  memAnomalies: true
};

const session = conveneIncidentWarRoom(criticalIncident, { quorumThreshold: 75 });
assert.ok(session.sessionId.startsWith('warroom-'));
assert.strictEqual(session.targetWorkload, 'api-server-7bc9-44x');
assert.strictEqual(session.opinions.length, 4, 'Should contain 3 specialists + 1 Commander');
assert.strictEqual(session.consensus.quorumApproved, true);
// B-10 (intentional): transcript now labels itself a synthetic heuristic.
assert.ok(session.transcriptMarkdown.includes('Heuristic Incident War Room Scoring Transcript (synthetic, runner: none)'));
assert.ok(session.transcriptMarkdown.includes('Incident Commander'));
console.log(`✔ Test 3 passed: conveneIncidentWarRoom scored 4 heuristic viewpoints and met quorum (Score: ${session.consensus.consensusScore}%).`);

// Test 4: generateWarRoomTranscript markdown structure
const transcript = generateWarRoomTranscript(session);
assert.ok(transcript.includes('Heuristic Viewpoint Scoring'));
assert.ok(transcript.includes('Quorum Consensus Determination'));
assert.ok(transcript.includes('QUORUM APPROVED'));
console.log('✔ Test 4 passed: generateWarRoomTranscript generated structured Markdown post-mortem.');

// Test 5 (B-10 regression, High): no evidence => NO_DATA, no invented
// incident/findings/confidence, synthetic marking, never an EXECUTE order.
const noEvidence = conveneIncidentWarRoom({ severity: 'CRITICAL' });
assert.strictEqual(noEvidence.status, 'NO_DATA');
assert.strictEqual(noEvidence.consensus.finalVerdict, 'NO_DATA');
assert.strictEqual(noEvidence.consensus.quorumApproved, false);
assert.strictEqual(noEvidence.opinions.length, 0);
assert.strictEqual(noEvidence.synthetic, true);
assert.strictEqual(noEvidence.runner, 'none');
assert.ok(noEvidence.transcriptMarkdown.includes('NO_DATA'));
assert.ok(!JSON.stringify(noEvidence).includes('EXECUTE'), 'NO_DATA session must carry no EXECUTE order');

const assertionOnly = conveneIncidentWarRoom({ pod: 'db-1', severity: 'CRITICAL', mitreTechnique: 'T1059' });
assert.strictEqual(assertionOnly.status, 'NO_DATA', 'Target+severity+technique without evidence signals is not evidence');

assert.strictEqual(session.synthetic, true);
assert.strictEqual(session.runner, 'none');
assert.ok(!JSON.stringify(session).includes('EXECUTE_SOAR_CONTAINMENT'), 'Heuristic must never emit EXECUTE_SOAR_CONTAINMENT');
assert.ok(!JSON.stringify(session).includes('Feodo'), 'No invented threat-feed match');
assert.ok(!JSON.stringify(session).includes('evidence vault'), 'No invented evidence-vault finding');
assert.ok(session.opinions.every(op => op.confidence === null), 'No fabricated confidences');
const commander = session.opinions.find(op => op.role === WARROOM_ROLES.INCIDENT_COMMANDER);
assert.strictEqual(commander.finalOrder, 'RECOMMENDATION_ONLY_NO_EXECUTION');
assert.strictEqual(commander.recommendation, 'RECOMMEND_CONTAINMENT_REVIEW');

// Evidence nested under `evidence` is read through (MCP shape, B-10).
const nested = conveneIncidentWarRoom({ incidentId: 'IR-1', evidence: { pod: 'db-1', severity: 'CRITICAL', isC2: true } });
assert.strictEqual(nested.targetWorkload, 'db-1');
assert.strictEqual(nested.severity, 'CRITICAL');
assert.strictEqual(nested.status, 'HEURISTIC_ASSESSMENT');
console.log('✔ Test 5 passed: B-10 NO_DATA without evidence, synthetic heuristic, no EXECUTE order or invented findings.');

// Test 6 (B-51): quorum clamped to (50,100], confidences validated.
const zeroQuorum = calculateConsensusScore(dissentingOpinions, 0);
assert.strictEqual(zeroQuorum.quorumThreshold, 51, 'Quorum 0 must clamp into (50,100]');
assert.strictEqual(zeroQuorum.quorumApproved, false, 'Dissenting majority must not approve at clamped quorum');
assert.strictEqual(calculateConsensusScore(unanimousOpinions, 1000).quorumThreshold, 100);
assert.strictEqual(calculateConsensusScore(unanimousOpinions, NaN).quorumThreshold, 75);
const zeroConfidence = calculateConsensusScore([
  { role: 'A', verdict: 'CONTAIN', confidence: 0 },
  { role: 'B', verdict: 'MONITOR', confidence: 100 }
], 75);
assert.strictEqual(zeroConfidence.consensusScore, 0, 'Confidence 0 must stay 0, not become 75');
const negativeConfidence = calculateConsensusScore([
  { role: 'A', verdict: 'CONTAIN', confidence: -50 },
  { role: 'B', verdict: 'MONITOR', confidence: 50 }
], 75);
assert.strictEqual(negativeConfidence.consensusScore, 0, 'Negative confidence clamps to 0 and cannot invert weights');
const clampedSession = conveneIncidentWarRoom(criticalIncident, { quorumThreshold: 0 });
assert.strictEqual(clampedSession.quorumThreshold, 51);
console.log('✔ Test 6 passed: B-51 quorum clamped to (50,100], confidences validated to [0,100].');

// Test 7 (B-68): type coercion without crash, debate NaN, transcript
// injection, crypto session id.
assert.doesNotThrow(() => conveneIncidentWarRoom({ pod: 123, severity: 42 }));
assert.strictEqual(conveneIncidentWarRoom({ pod: 123, severity: 42 }).status, 'NO_DATA');
assert.doesNotThrow(() => conveneIncidentWarRoom(null, null));
const debated = conductAgentDebateRound(
  [{ role: WARROOM_ROLES.FORENSICS }, { role: WARROOM_ROLES.SRE_RELIABILITY, confidence: 'x' }],
  { action: 'DELETE_POD' }
);
assert.ok(debated.every(op => op.confidence === null), 'Missing/invalid confidence must stay null, not NaN');
const injected = conveneIncidentWarRoom({
  pod: 'evil`\n# Pwned [x](http://example.invalid)',
  severity: 'HIGH',
  anomaliesCount: 3
});
assert.ok(!injected.transcriptMarkdown.includes('# Pwned'), 'Transcript must sanitize markdown injection');
assert.ok(!injected.transcriptMarkdown.includes(']('), 'Transcript must strip link injection syntax');
assert.ok(/^warroom-[0-9a-f-]{36}$/.test(session.sessionId), 'Session id must be a crypto UUID');
console.log('✔ Test 7 passed: B-68 coercion, debate confidence, transcript sanitization, crypto sessionId.');

console.log('🎉 All Autonomous Multi-Agent Incident War Room tests passed successfully!\n');
