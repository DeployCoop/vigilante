/**
 * Autonomous Dynamic Red Team Agent (BloodHound Attack-Path Emulation Engine)
 * Parses identity attack graphs, maps shortest paths to High-Value Targets (HVTs),
 * and emulates dynamic adversary chains against Blue SOC detections and SOAR containment.
 */

import crypto from 'node:crypto';
import { isolatePod, quarantineAccount } from './soar.js';
import { logger } from '../utils/logger.js';

/**
 * Standard relationship mapping to MITRE ATT&CK techniques
 */
export const RELATIONSHIP_MITRE_MAP = {
  'MemberOf': 'T1078.003',
  'HasRole': 'T1078.003',
  'CanImpersonate': 'T1550',
  'SecretsReader': 'T1552.007',
  'AdminTo': 'T1548',
  'ClusterAdminBinding': 'T1078',
  'GenericAll': 'T1098',
  'WriteDacl': 'T1484'
};

/**
 * Parse BloodHound CE graph data (nodes & edges) and calculate shortest paths to target
 * @param {Object} bloodhoundData { nodes: Array<{ id, type, label, isHVT }>, edges: Array<{ source, target, relationship }> }
 * @param {string} [targetHvt='cluster-admin']
 * @returns {Array<Object>} List of shortest attack paths
 */
export function buildAttackGraphFromBloodhound(bloodhoundData = {}, targetHvt = 'cluster-admin') {
  const nodes = bloodhoundData.nodes || [];
  const edges = bloodhoundData.edges || [];

  const adjacency = new Map();
  for (const edge of edges) {
    if (!adjacency.has(edge.source)) adjacency.set(edge.source, []);
    adjacency.get(edge.source).push(edge);
  }

  const hvtNode = nodes.find(n => n.id === targetHvt || n.label === targetHvt || n.isHVT);
  const targetId = hvtNode ? hvtNode.id : targetHvt;

  // Find all entry points (nodes with no incoming edges or marked as compromised)
  const incoming = new Set(edges.map(e => e.target));
  const entryNodes = nodes.filter(n => n.compromised || !incoming.has(n.id));
  // The target HVT is never its own attack path: an HVT with no incoming
  // edges otherwise "qualifies" as an entry point and yields a spurious
  // 0-hop path from itself that sorts ahead of every real path.
  const rawStarts = entryNodes.length > 0 ? entryNodes : (nodes.length > 0 ? [nodes[0]] : []);
  const candidateStarts = rawStarts.filter(n => n.id !== targetId);

  const discoveredPaths = [];

  for (const start of candidateStarts) {
    // Breadth-First Search (BFS) for shortest path to target
    const queue = [[start.id]];
    const visited = new Set([start.id]);

    while (queue.length > 0) {
      const currentPath = queue.shift();
      const current = currentPath[currentPath.length - 1];

      if (current === targetId) {
        // Reconstruct path with edge metadata
        const hops = [];
        for (let i = 0; i < currentPath.length - 1; i++) {
          const s = currentPath[i];
          const t = currentPath[i + 1];
          const edge = (adjacency.get(s) || []).find(e => e.target === t) || { relationship: 'AdminTo' };
          const mitre = RELATIONSHIP_MITRE_MAP[edge.relationship] || 'T1078';
          hops.push({
            step: i + 1,
            from: s,
            to: t,
            relationship: edge.relationship,
            mitreTechnique: mitre
          });
        }
        discoveredPaths.push({
          startId: start.id,
          targetId,
          hopCount: hops.length,
          hops
        });
        break;
      }

      for (const edge of (adjacency.get(current) || [])) {
        if (!visited.has(edge.target)) {
          visited.add(edge.target);
          queue.push([...currentPath, edge.target]);
        }
      }
    }
  }

  // Sort paths by shortest hop count
  discoveredPaths.sort((a, b) => a.hopCount - b.hopCount);
  return discoveredPaths;
}

/**
 * Validate the hops shape of an attack path. A caller that hands over a
 * graph object without `.hops` (or with malformed hops) previously got a
 * silent 0-hop "uncontained" run; fail closed with a clear error instead.
 */
function validateAttackPath(attackPath) {
  if (!attackPath || typeof attackPath !== 'object' || Array.isArray(attackPath)) {
    throw new Error('simulateDynamicAttackChain requires an attack path object with a hops array');
  }
  if (!Array.isArray(attackPath.hops)) {
    throw new Error('simulateDynamicAttackChain requires attackPath.hops to be an array of { step, from, to, relationship } hops');
  }
  return attackPath.hops.map((hop, idx) => {
    if (!hop || typeof hop !== 'object' || Array.isArray(hop)) {
      throw new Error(`attackPath.hops[${idx}] must be an object`);
    }
    if (typeof hop.from !== 'string' || hop.from.length === 0 ||
        typeof hop.to !== 'string' || hop.to.length === 0) {
      throw new Error(`attackPath.hops[${idx}] requires non-empty string 'from' and 'to'`);
    }
    const step = hop.step === undefined ? idx + 1 : hop.step;
    if (!Number.isInteger(step) || step < 1) {
      throw new Error(`attackPath.hops[${idx}].step must be a positive integer`);
    }
    return {
      step,
      from: hop.from,
      to: hop.to,
      relationship: typeof hop.relationship === 'string' && hop.relationship ? hop.relationship : 'unknown',
      mitreTechnique: typeof hop.mitreTechnique === 'string' && hop.mitreTechnique ? hop.mitreTechnique : 'unknown'
    };
  });
}

/**
 * Emulate (model) an adversary chain along an attack path.
 *
 * Honesty contract (Rule 4): this is a deterministic model, not a sensor
 * observation and not a live execution. The result is marked
 * `synthetic: true, runner: 'none'`; "detection" is the modeled step
 * threshold, and containment is only ever *staged* (`apply: false`) — so
 * `contained` stays false and no step is claimed BLOCKED unless a
 * containment result actually reports it was applied to a cluster.
 *
 * @param {Object} attackPath Discovered attack path from buildAttackGraphFromBloodhound
 * @param {Object} [options={}]
 * @param {number} [options.detectionStep] Modeled detection step (default min(hops, 2))
 * @param {boolean} [options.autoContain=true] Stage a SOAR containment at the modeled detection step
 * @param {string} [options.namespace='default'] Namespace for staged containment
 * @param {string} [options.clusterName] Cluster binding required to stage pod isolation
 * @param {string} [options.provider] Provider binding required to stage pod isolation
 * @returns {Object} Simulation execution result (synthetic)
 */
export async function simulateDynamicAttackChain(attackPath, options = {}) {
  if (!options || typeof options !== 'object' || Array.isArray(options)) {
    throw new Error(
      'simulateDynamicAttackChain options must be an object like { autoContain: true } — ' +
      'a positional target/apply argument is not accepted'
    );
  }
  const hops = validateAttackPath(attackPath);
  if (options.autoContain !== undefined && typeof options.autoContain !== 'boolean') {
    throw new Error('simulateDynamicAttackChain options.autoContain must be a boolean');
  }
  if (options.detectionStep !== undefined &&
      (!Number.isInteger(options.detectionStep) || options.detectionStep < 1)) {
    throw new Error('simulateDynamicAttackChain options.detectionStep must be a positive integer');
  }
  const simulationId = `sim-adv-${Date.now().toString(36)}-${crypto.randomBytes(3).toString('hex')}`;
  const executedSteps = [];
  // `contained` is only true when a containment was actually applied.
  // Staging (apply:false) and autoContain:false are explicitly not that.
  let contained = false;
  let containmentStatus = 'NONE'; // NONE | NOT_REQUESTED | STAGED | FAILED | APPLIED
  let containmentStep = null; // step at which containment was APPLIED (else null)
  let containmentActionId = null;
  let containmentError = null;
  let modeledDetectionStep = null;

  // Modeled detection threshold — arithmetic, not a sensor observation.
  const detectionStepTarget = options.detectionStep || Math.min(hops.length, 2);

  for (const hop of hops) {
    const stepRecord = {
      step: hop.step,
      from: hop.from,
      to: hop.to,
      relationship: hop.relationship,
      mitreTechnique: hop.mitreTechnique,
      status: 'MODELED_EXECUTED',
      detected: false,
      detectedModeled: false,
      synthetic: true
    };

    if (detectionStepTarget >= 1 && hop.step >= detectionStepTarget && modeledDetectionStep === null) {
      stepRecord.detected = true;
      stepRecord.detectedModeled = true;
      modeledDetectionStep = hop.step;

      if (options.autoContain === false) {
        containmentStatus = 'NOT_REQUESTED';
        stepRecord.status = 'MODELED_DETECTED_NO_CONTAINMENT';
      } else {
        try {
          const namespace = typeof options.namespace === 'string' && options.namespace
            ? options.namespace : 'default';
          let res;
          if (hop.from.includes('sa-') || hop.from.includes('serviceaccount')) {
            res = await quarantineAccount(hop.from, namespace, { apply: false });
          } else {
            res = await isolatePod(hop.from, namespace, {
              apply: false,
              clusterName: options.clusterName || null,
              provider: options.provider || null
            });
          }
          containmentActionId = res.containmentId || res.id || null;
          if (res.appliedToCluster === true || res.executed === true || res.status === 'ACTIVE') {
            containmentStatus = 'APPLIED';
            contained = true;
            containmentStep = hop.step;
            stepRecord.status = 'BLOCKED_BY_SOAR';
          } else {
            // Staged record only: nothing was applied, nothing is blocked.
            containmentStatus = 'STAGED';
            stepRecord.status = 'MODELED_DETECTED_CONTAINMENT_STAGED';
          }
        } catch (err) {
          containmentStatus = 'FAILED';
          containmentError = err.message;
          stepRecord.status = 'MODELED_DETECTED_CONTAINMENT_FAILED';
        }
      }
      executedSteps.push(stepRecord);
      // The chain stops here as a modeling assumption, not because a
      // live adversary was observed to halt.
      break;
    }

    executedSteps.push(stepRecord);
  }

  logger.info('ADVERSARY', `Simulation ${simulationId} (synthetic, runner:none): modeled detection at step ${modeledDetectionStep || 'none'}, containment ${containmentStatus}`);

  return {
    simulationId,
    synthetic: true,
    runner: 'none',
    modeled: true,
    target: attackPath.targetId ?? null,
    totalHops: hops.length,
    stepsExecuted: executedSteps.length,
    contained,
    containmentStatus,
    containmentStep,
    modeledDetectionStep,
    detectionStep: modeledDetectionStep,
    containmentActionId,
    containmentError,
    timeline: executedSteps,
    timestamp: new Date().toISOString()
  };
}

/**
 * Calculate adversary resilience scorecard from a modeled simulation.
 * MTTD/MTTR are modeled arithmetic derived from the detection step, not
 * measured seconds; they are labeled as such in every field that carries
 * them.
 * @param {Object} simulationResult
 * @returns {Object} Scorecard (synthetic, modeled MTTD/MTTR)
 */
export function calculateAdversaryResilienceScore(simulationResult) {
  if (!simulationResult || typeof simulationResult !== 'object' || Array.isArray(simulationResult)) {
    throw new Error('calculateAdversaryResilienceScore requires a simulation result object');
  }
  const { contained, containmentStep, totalHops } = simulationResult;
  const detectionStep = simulationResult.modeledDetectionStep ??
    simulationResult.detectionStep ?? containmentStep ?? null;
  const containmentStatus = simulationResult.containmentStatus ||
    (contained ? 'APPLIED' : 'NONE');
  const detected = Number.isInteger(detectionStep) && detectionStep >= 1;

  let modeledMttdSec = 0;
  let modeledMttrSec = 0;
  let score = 0;

  if (detected) {
    modeledMttdSec = detectionStep * 4;
    modeledMttrSec = modeledMttdSec + 15;
    // Guard the degenerate totalHops: 0 simulation: dividing by it made
    // the score NaN (graded 'F') for an instantly-contained run.
    const safeTotalHops = Number.isFinite(totalHops) && totalHops > 0 ? totalHops : 1;
    const efficiencyRatio = (safeTotalHops - detectionStep + 1) / safeTotalHops;
    score = Math.min(100, Math.max(0, Math.round(75 + efficiencyRatio * 25)));
  } else {
    modeledMttdSec = (Number.isFinite(totalHops) ? totalHops : 0) * 10;
    modeledMttrSec = 999;
    score = 30;
  }

  let grade = 'F';
  if (score >= 95) grade = 'A+';
  else if (score >= 90) grade = 'A';
  else if (score >= 80) grade = 'B';
  else if (score >= 70) grade = 'C';
  else if (score >= 60) grade = 'D';

  let verdict;
  if (contained === true && containmentStatus === 'APPLIED') verdict = 'ADVERSARY_HALTED';
  else if (containmentStatus === 'STAGED') verdict = 'MODELED_DETECTION_CONTAINMENT_STAGED_NOT_APPLIED';
  else if (containmentStatus === 'FAILED') verdict = 'MODELED_DETECTION_CONTAINMENT_FAILED';
  else if (detected) verdict = 'MODELED_DETECTION_NO_CONTAINMENT';
  else verdict = 'NO_MODELED_DETECTION';

  return {
    synthetic: true,
    runner: 'none',
    modeled: true,
    score,
    grade,
    // Kept for compatibility; these are modeled, not measured.
    mttdSec: modeledMttdSec,
    mttrSec: modeledMttrSec,
    modeledMttdSec,
    modeledMttrSec,
    mttdModeled: true,
    mttrModeled: true,
    contained: contained === true,
    containmentStatus,
    modeledDetectionStep: detected ? detectionStep : null,
    verdict
  };
}

function mdCell(value) {
  return String(value ?? 'unknown').replace(/[\r\n|]/g, ' ').replace(/`/g, "'");
}

/**
 * Generate Markdown report for the modeled adversary simulation. The
 * report carries the synthetic/runner marking and labels MTTD/MTTR as
 * modeled; a staged containment is never rendered as BLOCKED.
 * @param {Object} simulation
 * @param {Object} scorecard
 * @returns {string}
 */
export function generateAdversaryReport(simulation, scorecard) {
  if (!simulation || typeof simulation !== 'object' || !Array.isArray(simulation.timeline)) {
    throw new Error('generateAdversaryReport requires a simulation result with a timeline array');
  }
  if (!scorecard || typeof scorecard !== 'object') {
    throw new Error('generateAdversaryReport requires a scorecard object');
  }
  const statusLabel = (s) => {
    if (s.status === 'BLOCKED_BY_SOAR') return '🛑 **BLOCKED BY SOAR (applied)**';
    if (s.status === 'MODELED_DETECTED_CONTAINMENT_STAGED') return '📋 Modeled detection — containment STAGED, not applied';
    if (s.status === 'MODELED_DETECTED_CONTAINMENT_FAILED') return '⚠ Modeled detection — containment staging FAILED';
    if (s.status === 'MODELED_DETECTED_NO_CONTAINMENT') return '👁 Modeled detection — no containment requested';
    return '✔ Modeled executed';
  };
  return [
    `# 🎯 Autonomous Dynamic Red Team Adversary Report (Synthetic Model)`,
    ``,
    `> ⚠ **Synthetic simulation** (\`synthetic: true\`, \`runner: 'none'\`): detection, MTTD/MTTR, and chain halting are modeled arithmetic, not sensor observations or live execution. Containment is staged only unless marked applied.`,
    ``,
    `**Simulation ID**: \`${mdCell(simulation.simulationId)}\`  `,
    `**Target High-Value Asset**: \`${mdCell(simulation.target)}\`  `,
    `**Contained (actually applied)**: **${simulation.contained === true ? 'YES' : 'NO'}** (containment status: ${mdCell(simulation.containmentStatus || scorecard.containmentStatus || 'NONE')})  `,
    `**Defense Grade (modeled)**: **[${mdCell(scorecard.grade)}]** (${scorecard.score}/100)  `,
    `**Verdict**: **${mdCell(scorecard.verdict)}**  `,
    `**Modeled Mean Time to Detect (MTTD, modeled — not measured)**: \`${scorecard.modeledMttdSec ?? scorecard.mttdSec}s\`  `,
    `**Modeled Mean Time to Remediate (MTTR, modeled — not measured)**: \`${scorecard.modeledMttrSec ?? scorecard.mttrSec}s\`  `,
    ``,
    `---`,
    ``,
    `## Modeled Execution Timeline & Attack Path Hops`,
    ``,
    `| Step | Source Identity | Target Node | Relationship | MITRE ATT&CK | Status |`,
    `| :--- | :--- | :--- | :--- | :--- | :--- |`,
    ...simulation.timeline.map(s =>
      `| ${s.step} | \`${mdCell(s.from)}\` | \`${mdCell(s.to)}\` | \`${mdCell(s.relationship)}\` | \`${mdCell(s.mitreTechnique)}\` | ${statusLabel(s)} |`
    ),
    ``,
    `---`,
    `*Generated by Vigilante Autonomous Purple Team Adversary Engine — synthetic model, runner: none*`
  ].join('\n');
}

export {
  buildAttackGraphFromBloodhound as findBloodHoundAttackPaths
};
