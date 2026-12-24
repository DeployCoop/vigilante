/**
 * VIGILANTE Heuristic Incident War Room (rule-based scorer, not agents)
 * Four labelled heuristic viewpoints (Forensics, Threat Intel, SRE Blast
 * Radius, Incident Commander) score caller-supplied incident evidence
 * against fixed rules and report whether a quorum threshold is met.
 *
 * Honesty rules (sweep4 B-10/B-51/B-68): this is a synthetic heuristic —
 * every session carries synthetic:true, runner:'none'. It invents no
 * findings, feeds, confidences, severity, technique, or target; without
 * real evidence fields it returns NO_DATA. It never emits an EXECUTE
 * order: the commander output is a recommendation for human review.
 */

import crypto from 'node:crypto';
import { logger } from '../utils/logger.js';

export const WARROOM_ROLES = {
  FORENSICS: 'Forensics Specialist',
  THREAT_INTEL: 'Cyber Threat Intelligence Specialist',
  SRE_RELIABILITY: 'Site Reliability & Blast-Radius Specialist',
  INCIDENT_COMMANDER: 'Incident Commander'
};

const VALID_SEVERITIES = new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']);

/** Coerce to a trimmed string or null; never throws on numeric input (B-68). */
function asString(value) {
  if (typeof value === 'string' && value.trim()) return value.trim();
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  return null;
}

/** Clamp quorum to (50, 100]; invalid input falls back to 75 (B-51). */
function clampQuorum(value) {
  const n = typeof value === 'number' ? value : Number(value);
  if (!Number.isFinite(n)) return 75;
  return Math.min(100, Math.max(51, Math.round(n)));
}

/** Validate a confidence to [0,100]; missing/invalid -> null (B-51/B-68). */
function validConfidence(value) {
  const n = typeof value === 'number' ? value : (value == null ? NaN : Number(value));
  if (!Number.isFinite(n)) return null;
  return Math.min(100, Math.max(0, n));
}

function sanitizeTranscriptField(value, maxLen = 200) {
  // Strip control chars/newlines and markdown/HTML metacharacters so a
  // caller-supplied workload/severity cannot inject transcript structure.
  const cleaned = String(value ?? 'UNKNOWN')
    .replace(/[\x00-\x1f\x7f]/g, ' ')
    .replace(/[`*_#[\]<>|\\()]/g, '')
    .trim();
  return (cleaned || 'UNKNOWN').slice(0, maxLen);
}

/**
 * Extract the evidence actually supplied. Returns the normalized fields
 * plus the list of evidence signals present; severity/target/technique
 * alone are assertions, not evidence.
 */
function extractEvidence(incidentData) {
  const data = incidentData && typeof incidentData === 'object' ? incidentData : {};
  // MCP callers may nest the incident under `evidence` (B-10); read it
  // through instead of discarding it.
  const nested = data.evidence && typeof data.evidence === 'object' && !Array.isArray(data.evidence)
    ? data.evidence : {};
  const merged = { ...nested, ...data };
  delete merged.evidence;

  const targetWorkload = asString(merged.pod) || asString(merged.sourcePod)
    || asString(merged.target) || asString(merged.affectedPod)
    || asString(merged.workload) || asString(merged.targetWorkload);
  const severityRaw = asString(merged.severity);
  const severity = severityRaw && VALID_SEVERITIES.has(severityRaw.toUpperCase())
    ? severityRaw.toUpperCase() : null;
  const mitreTechnique = asString(merged.mitreTechnique) || asString(merged.technique);

  const signals = [];
  const anomaliesCount = typeof merged.anomaliesCount === 'number' && merged.anomaliesCount > 0
    ? merged.anomaliesCount : null;
  if (anomaliesCount !== null) signals.push(`caller reported anomaliesCount=${anomaliesCount}`);
  if (merged.memAnomalies === true) signals.push('caller reported in-memory anomalies (memAnomalies)');
  if (merged.isC2 === true) signals.push('caller flagged isC2');
  const c2Ip = asString(merged.c2Ip);
  if (c2Ip) signals.push(`caller supplied c2Ip indicator ${sanitizeTranscriptField(c2Ip, 64)} (no feed lookup performed)`);
  for (const key of ['findings', 'alerts', 'telemetry', 'indicators']) {
    if (Array.isArray(merged[key]) && merged[key].length > 0) {
      signals.push(`caller supplied ${merged[key].length} ${key} entr${merged[key].length === 1 ? 'y' : 'ies'}`);
    }
  }
  if (typeof data.evidence === 'string' && data.evidence.trim()) {
    signals.push('caller supplied an evidence narrative');
  } else if (Array.isArray(data.evidence) && data.evidence.length > 0) {
    signals.push(`caller supplied ${data.evidence.length} evidence entries`);
  } else if (Object.keys(nested).length > 0 && signals.length === 0
    && (nested.pod || nested.severity || nested.mitreTechnique)) {
    // Nested incident assertion without a signal is still not evidence.
  }

  return {
    incidentId: asString(merged.incidentId),
    targetWorkload,
    severity,
    mitreTechnique,
    anomaliesCount,
    memAnomalies: merged.memAnomalies === true,
    isC2: merged.isC2 === true,
    c2Ip,
    signals
  };
}

/**
 * Convenes the heuristic war-room scorer over caller-supplied evidence.
 * Requires a target workload, a valid severity, and at least one
 * evidence signal; otherwise returns a NO_DATA session (B-10).
 * @param {Object} incidentData - Incident telemetry, alerts, and affected workloads
 * @param {Object} options - { quorumThreshold } clamped to (50,100]
 * @returns {Object} War Room session results (synthetic heuristic)
 */
export function conveneIncidentWarRoom(incidentData = {}, options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const sessionId = `warroom-${crypto.randomUUID()}`;
  const quorumThreshold = clampQuorum(opts.quorumThreshold !== undefined ? opts.quorumThreshold : 75);
  const ev = extractEvidence(incidentData);
  const createdAt = new Date().toISOString();

  const missing = [];
  if (!ev.targetWorkload) missing.push('target workload (pod/sourcePod/target/affectedPod)');
  if (!ev.severity) missing.push('valid severity (CRITICAL/HIGH/MEDIUM/LOW/INFO)');
  if (ev.signals.length === 0) missing.push('at least one evidence signal (anomaliesCount, memAnomalies, isC2, c2Ip, findings/alerts/telemetry/indicators, or evidence)');

  if (missing.length > 0) {
    const session = {
      sessionId,
      synthetic: true,
      runner: 'none',
      method: 'heuristic-rule-scorer',
      status: 'NO_DATA',
      incidentId: ev.incidentId,
      targetWorkload: ev.targetWorkload,
      severity: ev.severity,
      mitreTechnique: ev.mitreTechnique,
      quorumThreshold,
      evidenceSignals: ev.signals,
      missingEvidence: missing,
      opinions: [],
      consensus: {
        consensusScore: 0,
        quorumApproved: false,
        finalVerdict: 'NO_DATA',
        totalAgents: 0,
        containVotes: 0,
        dissentingCount: 0,
        dissentingOpinions: []
      },
      recommendation: 'NO_DATA: supply incident evidence before any containment recommendation can be scored',
      createdAt
    };
    session.transcriptMarkdown = generateWarRoomTranscript(session);
    logger.info('WARROOM', `War Room ${sessionId} returned NO_DATA (missing: ${missing.join('; ')})`);
    return session;
  }

  const { targetWorkload, severity, mitreTechnique } = ev;
  const techniqueNote = mitreTechnique
    ? `Caller mapped the incident to MITRE ATT&CK ${sanitizeTranscriptField(mitreTechnique, 32)} (not independently verified)`
    : 'No MITRE technique was supplied';

  // Heuristic viewpoints. Findings restate supplied evidence only;
  // confidence is null because no calibrated model produced one.
  const forensicsOpinion = {
    agentId: 'agent-forensics',
    role: WARROOM_ROLES.FORENSICS,
    verdict: severity === 'CRITICAL' || ev.anomaliesCount !== null || ev.memAnomalies ? 'CONTAIN' : 'INVESTIGATE',
    confidence: null,
    keyFindings: [
      `Caller reported severity ${severity} for workload ${sanitizeTranscriptField(targetWorkload)}`,
      ...ev.signals
    ],
    rationale: 'Heuristic rule: CRITICAL severity or reported memory/anomaly evidence scores toward containment; otherwise investigate first.',
    recommendedAction: 'REVIEW_FOR_ISOLATION'
  };

  const ctiOpinion = {
    agentId: 'agent-cti',
    role: WARROOM_ROLES.THREAT_INTEL,
    verdict: severity === 'CRITICAL' || ev.isC2 || ev.c2Ip ? 'CONTAIN' : 'MONITOR',
    confidence: null,
    keyFindings: [
      techniqueNote,
      ev.c2Ip
        ? `Caller supplied c2Ip indicator ${sanitizeTranscriptField(ev.c2Ip, 64)}; no threat-feed lookup was performed by this scorer`
        : 'No C2 indicator was supplied'
    ],
    rationale: 'Heuristic rule: CRITICAL severity or a caller-supplied C2 flag/indicator scores toward containment; otherwise monitor.',
    recommendedAction: 'REVIEW_FOR_IP_BLOCK_AND_ISOLATION'
  };

  const isProdDb = /db|database|payment/i.test(targetWorkload);
  const sreOpinion = {
    agentId: 'agent-sre',
    role: WARROOM_ROLES.SRE_RELIABILITY,
    verdict: isProdDb && severity !== 'CRITICAL' ? 'MONITOR' : 'CONTAIN',
    confidence: null,
    keyFindings: [
      isProdDb
        ? 'Workload name matches a datastore/payment pattern (name heuristic only); blast radius was not measured'
        : 'Workload name does not match a datastore/payment pattern (name heuristic only); blast radius was not measured',
      'Containment reversibility was not assessed by this scorer'
    ],
    rationale: isProdDb && severity !== 'CRITICAL'
      ? 'Heuristic rule: datastore/payment-named workloads below CRITICAL severity score toward monitoring pending secondary confirmation.'
      : 'Heuristic rule: no datastore/payment name pattern, or CRITICAL severity, scores toward containment.',
    recommendedAction: isProdDb && severity !== 'CRITICAL' ? 'REVIEW_FOR_THROTTLE_AND_AUDIT' : 'REVIEW_FOR_QUARANTINE'
  };

  const opinions = [forensicsOpinion, ctiOpinion, sreOpinion];
  const consensus = calculateConsensusScore(opinions, quorumThreshold);

  const commanderVerdict = {
    agentId: 'agent-commander',
    role: WARROOM_ROLES.INCIDENT_COMMANDER,
    verdict: consensus.quorumApproved ? 'CONTAIN' : 'INVESTIGATE',
    confidence: null,
    keyFindings: [
      `Heuristic quorum score: ${consensus.consensusScore}% (threshold: ${quorumThreshold}%)`,
      `Quorum met: ${consensus.quorumApproved ? 'YES' : 'NO'}`
    ],
    rationale: consensus.quorumApproved
      ? 'Heuristic quorum met. This is a recommendation for human review, not an execution order; no containment was performed.'
      : 'Heuristic quorum not met. Recommendation is continued investigation; no containment was performed.',
    // Never an EXECUTE order (B-10). Kept for shape compatibility.
    finalOrder: 'RECOMMENDATION_ONLY_NO_EXECUTION',
    recommendation: consensus.quorumApproved ? 'RECOMMEND_CONTAINMENT_REVIEW' : 'RECOMMEND_INVESTIGATION'
  };

  const session = {
    sessionId,
    synthetic: true,
    runner: 'none',
    method: 'heuristic-rule-scorer',
    status: 'HEURISTIC_ASSESSMENT',
    incidentId: ev.incidentId,
    targetWorkload,
    severity,
    mitreTechnique,
    quorumThreshold,
    evidenceSignals: ev.signals,
    opinions: [...opinions, commanderVerdict],
    consensus,
    recommendation: commanderVerdict.recommendation,
    createdAt
  };

  session.transcriptMarkdown = generateWarRoomTranscript(session);
  logger.info('WARROOM', `Heuristic War Room ${sessionId} for ${sanitizeTranscriptField(targetWorkload)}. Consensus: ${consensus.consensusScore}%`);

  return session;
}

/**
 * Calculates consensus score and quorum approval across opinions.
 * Quorum is clamped to (50,100]; confidences are validated to [0,100]
 * (0 stays 0, negative/over-range clamp, missing/invalid opinions carry
 * equal weight 1 rather than an invented confidence) (B-51/B-68).
 * @param {Array<Object>} opinions
 * @param {number} quorumThreshold
 * @returns {Object}
 */
export function calculateConsensusScore(opinions = [], quorumThreshold = 75) {
  const threshold = clampQuorum(quorumThreshold);
  const list = Array.isArray(opinions) ? opinions.filter(o => o && typeof o === 'object') : [];
  if (list.length === 0) {
    return {
      consensusScore: 0,
      quorumApproved: false,
      finalVerdict: 'NO_DATA',
      quorumThreshold: threshold,
      totalAgents: 0,
      containVotes: 0,
      dissentingCount: 0,
      dissentingOpinions: []
    };
  }

  let containScore = 0;
  let totalWeight = 0;
  const dissenting = [];

  for (const op of list) {
    const confidence = validConfidence(op.confidence);
    const weight = confidence === null ? 1 : confidence;
    totalWeight += weight;
    if (op.verdict === 'CONTAIN') {
      containScore += weight;
    } else {
      dissenting.push({
        role: asString(op.role) || 'UNKNOWN',
        verdict: asString(op.verdict) || 'UNKNOWN',
        rationale: asString(op.rationale)
      });
    }
  }

  const scorePct = totalWeight > 0 ? Math.round((containScore / totalWeight) * 100) : 0;
  const quorumApproved = totalWeight > 0 && scorePct >= threshold;

  return {
    consensusScore: scorePct,
    quorumApproved,
    finalVerdict: quorumApproved ? 'CONTAIN' : 'INVESTIGATE',
    quorumThreshold: threshold,
    totalAgents: list.length,
    containVotes: list.filter(o => o.verdict === 'CONTAIN').length,
    dissentingCount: dissenting.length,
    dissentingOpinions: dissenting
  };
}

/**
 * Conduct a structured debate round between specialist agents.
 * Missing/invalid confidence stays null instead of becoming NaN (B-68).
 * @param {Array<Object>} opinions - Current consortium opinions
 * @param {Object} proposedAction - { action, target, justification }
 * @returns {Array<Object>} Updated opinions with rebuttals
 */
export function conductAgentDebateRound(opinions = [], proposedAction = {}) {
  const list = Array.isArray(opinions) ? opinions : [];
  const action = proposedAction && typeof proposedAction === 'object' ? proposedAction.action : null;
  const isReversible = action !== 'DELETE_POD' && action !== 'PURGE_DATA';
  return list.map(op => {
    const base = op && typeof op === 'object' ? op : {};
    const confidence = validConfidence(base.confidence);
    let revisedConfidence = confidence;
    let rebuttal = null;

    if (base.role === WARROOM_ROLES.SRE_RELIABILITY && !isReversible) {
      revisedConfidence = confidence === null ? null : Math.max(20, confidence - 30);
      rebuttal = 'Action is non-reversible; risks production outage. Requesting shadow containment only.';
    } else if (base.role === WARROOM_ROLES.FORENSICS && isReversible) {
      revisedConfidence = confidence === null ? null : Math.min(100, confidence + 10);
      rebuttal = 'Reversible NetworkPolicy isolation preserves in-memory volatile forensic state.';
    }

    return { ...base, confidence: revisedConfidence, rebuttal };
  });
}

/**
 * Generates a Markdown transcript of the heuristic scoring session.
 * All caller-supplied fields are sanitized against markdown injection
 * (B-68); the transcript labels itself synthetic and never claims an
 * order was executed or signed.
 * @param {Object} session
 * @returns {string} Markdown transcript
 */
export function generateWarRoomTranscript(session = {}) {
  const s = session && typeof session === 'object' ? session : {};
  const c = s.consensus && typeof s.consensus === 'object' ? s.consensus : {};
  const opinions = Array.isArray(s.opinions) ? s.opinions : [];
  const isNoData = s.status === 'NO_DATA' || c.finalVerdict === 'NO_DATA' || opinions.length === 0;

  const header = `# Heuristic Incident War Room Scoring Transcript (synthetic, runner: none)
**Session ID**: \`${sanitizeTranscriptField(s.sessionId)}\`
**Target Workload**: \`${sanitizeTranscriptField(s.targetWorkload)}\`
**Initial Severity**: \`${sanitizeTranscriptField(s.severity)}\` | **MITRE Technique**: \`${sanitizeTranscriptField(s.mitreTechnique)}\`
**Timestamp**: \`${sanitizeTranscriptField(s.createdAt)}\`
**Method**: rule-based heuristic scorer over caller-supplied evidence; no agents deliberated and no action was executed.
`;

  if (isNoData) {
    const missing = Array.isArray(s.missingEvidence) && s.missingEvidence.length > 0
      ? s.missingEvidence.map(m => `- ${sanitizeTranscriptField(m)}`).join('\n')
      : '- incident evidence';
    return `${header}
---

## NO_DATA

No quorum was scored and no containment is recommended: the incident
evidence supplied was insufficient.

Missing:
${missing}
`;
  }

  return `${header}
---

## 1. Heuristic Viewpoint Scoring

${opinions.map(op => `### ${sanitizeTranscriptField(op.role)} (\`${sanitizeTranscriptField(op.agentId)}\`)
- **Verdict**: **${sanitizeTranscriptField(op.verdict)}** (Confidence: \`${validConfidence(op.confidence) === null ? 'n/a (heuristic)' : `${validConfidence(op.confidence)}%`}\`)
- **Rationale**: ${sanitizeTranscriptField(op.rationale, 500)}
- **Key Findings**:
${(Array.isArray(op.keyFindings) ? op.keyFindings : []).map(f => `  - ${sanitizeTranscriptField(f, 500)}`).join('\n')}
`).join('\n')}

---

## 2. Quorum Consensus Determination

| Metric | Value |
| :--- | :--- |
| **Quorum Threshold** | \`${sanitizeTranscriptField(s.quorumThreshold)}%\` |
| **Consensus Score** | **\`${sanitizeTranscriptField(c.consensusScore)}%\`** |
| **Quorum Result** | **${c.quorumApproved ? 'QUORUM APPROVED (containment review recommended; nothing executed)' : 'QUORUM REJECTED (investigation recommended)'}** |
| **Contain Votes** | \`${sanitizeTranscriptField(c.containVotes)} / ${sanitizeTranscriptField(c.totalAgents)}\` |
| **Dissenting Opinions** | \`${sanitizeTranscriptField(c.dissentingCount)}\` |

${c.dissentingCount > 0 && Array.isArray(c.dissentingOpinions) ? `### Dissenting Rationales:\n` + c.dissentingOpinions.map(d => `- **${sanitizeTranscriptField(d.role)}**: ${sanitizeTranscriptField(d.rationale, 500)}`).join('\n') : `*Heuristic viewpoints were unanimous.*`}

---
*Generated by the Vigilante heuristic war-room scorer (synthetic, runner: none). Recommendation only — no order was issued or executed.*
`;
}
