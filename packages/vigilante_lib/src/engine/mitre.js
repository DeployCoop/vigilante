import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import { BUILTIN_PLAYBOOKS } from './threats.js';
import { globalModuleRegistry } from '../modules/registry.js';
import { ensureVigilanteConfig, getVigilanteEvidenceDir, getHostEvidenceDir } from './config.js';
import { saveEvidenceFile } from './evidence.js';
import { autoSignIfConfigured } from './gpg.js';
import { logger } from '../utils/logger.js';

export const MITRE_TACTICS = [
  { id: 'TA0043', name: 'Reconnaissance' },
  { id: 'TA0042', name: 'Resource Development' },
  { id: 'TA0001', name: 'Initial Access' },
  { id: 'TA0002', name: 'Execution' },
  { id: 'TA0003', name: 'Persistence' },
  { id: 'TA0004', name: 'Privilege Escalation' },
  { id: 'TA0005', name: 'Defense Evasion' },
  { id: 'TA0006', name: 'Credential Access' },
  { id: 'TA0007', name: 'Discovery' },
  { id: 'TA0008', name: 'Lateral Movement' },
  { id: 'TA0009', name: 'Collection' },
  { id: 'TA0011', name: 'Command and Control' },
  { id: 'TA0010', name: 'Exfiltration' },
  { id: 'TA0040', name: 'Impact' }
];

export const CORE_TECHNIQUES = [
  { id: 'T1595', name: 'Active Scanning', tactic: 'Reconnaissance', primarySensor: 'Suricata, Zeek' },
  { id: 'T1190', name: 'Exploit Public-Facing Application', tactic: 'Initial Access', primarySensor: 'Suricata, Nuclei, ZAP' },
  { id: 'T1078', name: 'Valid Accounts', tactic: 'Initial Access', primarySensor: 'Wazuh, BloodHound, NetExec' },
  { id: 'T1059', name: 'Command and Scripting Interpreter', tactic: 'Execution', primarySensor: 'Falco, Wazuh' },
  { id: 'T1611', name: 'Escape to Host', tactic: 'Privilege Escalation', primarySensor: 'Falco, Kube-Bench' },
  { id: 'T1548', name: 'Abuse Elevation Control Mechanism', tactic: 'Privilege Escalation', primarySensor: 'Falco, Wazuh' },
  { id: 'T1070', name: 'Indicator Removal on Host', tactic: 'Defense Evasion', primarySensor: 'Falco, Wazuh' },
  { id: 'T1110', name: 'Brute Force', tactic: 'Credential Access', primarySensor: 'Flamingo, NetExec, Wazuh' },
  { id: 'T1558', name: 'Steal or Forge Kerberos Tickets', tactic: 'Credential Access', primarySensor: 'BloodHound, NetExec' },
  { id: 'T1552', name: 'Unsecured Credentials', tactic: 'Credential Access', primarySensor: 'Trivy, Flamingo' },
  { id: 'T1046', name: 'Network Service Discovery', tactic: 'Discovery', primarySensor: 'Suricata, Zeek, Naabu' },
  { id: 'T1087', name: 'Account Discovery', tactic: 'Discovery', primarySensor: 'BloodHound, NetExec' },
  { id: 'T1557', name: 'Adversary-in-the-Middle', tactic: 'Lateral Movement', primarySensor: 'Suricata, Zeek, NetExec' },
  { id: 'T1021', name: 'Remote Services (SMB/RDP/SSH)', tactic: 'Lateral Movement', primarySensor: 'NetExec, Zeek, Wazuh' },
  { id: 'T1071', name: 'Application Layer Protocol', tactic: 'Command and Control', primarySensor: 'Suricata, Zeek' },
  { id: 'T1571', name: 'Non-Standard Port', tactic: 'Command and Control', primarySensor: 'Zeek, Suricata' },
  { id: 'T1041', name: 'Exfiltration Over C2 Channel', tactic: 'Exfiltration', primarySensor: 'Suricata, Zeek' },
  { id: 'T1486', name: 'Data Encrypted for Impact', tactic: 'Impact', primarySensor: 'Falco, Wazuh' }
];

/**
 * Generate MITRE ATT&CK coverage matrix comparing simulated playbooks and deployed sensor modules
 * @param {Object} [options]
 * @returns {Object} MITRE coverage report with statistics and gaps
 */
const SCANNER_BINARIES = {
  Nuclei: ['nuclei'],
  Trivy: ['trivy'],
  NetExec: ['netexec', 'nxc'],
  Naabu: ['naabu']
};

/** Is an executable with this name present on PATH? (No execution.) */
function binaryOnPath(name) {
  const dirs = String(process.env.PATH || '').split(path.delimiter).filter(Boolean);
  for (const dir of dirs) {
    try {
      fsSync.accessSync(path.join(dir, name), fsSync.constants.X_OK);
      return true;
    } catch { /* keep looking */ }
  }
  return false;
}

export function generateMitreCoverageMatrix(options = {}) {
  // Collect simulated techniques from built-in playbooks
  const simulatedTechniques = new Map();
  for (const pb of BUILTIN_PLAYBOOKS) {
    for (const mt of pb.mitreTechniques || []) {
      const baseId = mt.id.split('.')[0];
      simulatedTechniques.set(baseId, {
        id: mt.id,
        name: mt.name,
        tactic: mt.tactic,
        playbook: pb.id
      });
    }
  }

  // Registered modules are known to the registry; that alone does NOT
  // prove the sensor is deployed or running. Running state is only
  // claimed when the caller supplies it (options.runningModules).
  const registeredModuleNames = (options.registeredModuleNames
    || globalModuleRegistry.getAll().map(m => (m.id || m.name || '').toLowerCase()))
    .map(n => String(n).toLowerCase());
  const runningModuleNames = new Set((options.runningModules || []).map(n => String(n).toLowerCase()));

  // Built-in scanners count only when actually available: a binary on
  // PATH, or explicitly declared by the caller
  // (options.availableScanners: ['Nuclei', ...]). Never unconditional.
  const declaredScanners = options.availableScanners
    ? new Set([...options.availableScanners].map(n => String(n).toLowerCase()))
    : null;
  const scannerAvailability = {};
  for (const [name, binaries] of Object.entries(SCANNER_BINARIES)) {
    scannerAvailability[name] = declaredScanners
      ? declaredScanners.has(name.toLowerCase())
      : binaries.some(binaryOnPath);
  }

  const moduleSensors = ['Suricata', 'Zeek', 'Falco', 'Wazuh', 'BloodHound', 'Flamingo'];

  const matrix = [];
  let fullCount = 0;
  let partialCount = 0;

  for (const tech of CORE_TECHNIQUES) {
    const isSimulated = simulatedTechniques.has(tech.id);
    const sensorDetails = [];

    for (const name of moduleSensors) {
      if (!tech.primarySensor.includes(name)) continue;
      if (!registeredModuleNames.includes(name.toLowerCase())) continue;
      sensorDetails.push({
        name,
        source: 'registered-module',
        state: runningModuleNames.has(name.toLowerCase()) ? 'running' : 'registered (running not verified)'
      });
    }
    for (const name of Object.keys(SCANNER_BINARIES)) {
      if (!tech.primarySensor.includes(name)) continue;
      if (!scannerAvailability[name]) continue;
      sensorDetails.push({ name, source: 'scanner-binary', state: 'available on PATH (not a running sensor)' });
    }

    const sensors = sensorDetails.map(s => s.name);
    const hasSensorCoverage = sensors.length > 0;
    const isFullyCovered = isSimulated && hasSensorCoverage;
    const isPartiallyCovered = !isFullyCovered && (isSimulated || hasSensorCoverage);

    if (isFullyCovered) fullCount++;
    else if (isPartiallyCovered) partialCount++;

    matrix.push({
      id: tech.id,
      name: tech.name,
      tactic: tech.tactic,
      simulated: isSimulated,
      playbook: simulatedTechniques.get(tech.id)?.playbook || null,
      sensors,
      sensorDetails,
      status: isFullyCovered ? 'FULL' : isPartiallyCovered ? 'PARTIAL' : 'GAP'
    });
  }

  const total = CORE_TECHNIQUES.length;
  const gapCount = total - fullCount - partialCount;
  // Headline percent is FULL coverage only; PARTIAL is reported
  // separately so the headline never overstates detection coverage.
  const coveragePercent = Math.round((fullCount / total) * 100);
  const partialOrFullPercent = Math.round(((fullCount + partialCount) / total) * 100);

  const tacticBreakdown = {};
  for (const t of MITRE_TACTICS) {
    const items = matrix.filter(m => m.tactic.toLowerCase() === t.name.toLowerCase());
    const full = items.filter(m => m.status === 'FULL').length;
    const partial = items.filter(m => m.status === 'PARTIAL').length;
    tacticBreakdown[t.name] = {
      total: items.length,
      covered: full,
      full,
      partial,
      gap: items.length - full - partial,
      percent: items.length > 0 ? Math.round((full / items.length) * 100) : 0,
      partialOrFullPercent: items.length > 0 ? Math.round(((full + partial) / items.length) * 100) : 0
    };
  }

  return {
    generatedAt: new Date().toISOString(),
    totalTechniques: total,
    // coveredTechniques is FULL coverage only (simulated AND sensor).
    coveredTechniques: fullCount,
    fullTechniques: fullCount,
    partialTechniques: partialCount,
    anyCoveredTechniques: fullCount + partialCount,
    gapTechniques: gapCount,
    coveragePercent,
    fullCoveragePercent: coveragePercent,
    partialOrFullPercent,
    matrix,
    tacticBreakdown,
    registeredModules: registeredModuleNames,
    runningModules: [...runningModuleNames],
    scannerAvailability,
    // Back-compat alias; these are registered, not verified running.
    activeModules: registeredModuleNames,
    sensorStateNote: 'Module sensors are registered in the module registry; running/deployed state is not verified unless listed in runningModules. Scanner entries are binaries available on PATH, not running sensors.'
  };
}

/**
 * Generate a Markdown report from a MITRE coverage matrix
 * @param {Object} matrixReport
 * @returns {string} GitHub Flavored Markdown formatted report
 */
export function generateMitreMarkdownReport(matrixReport) {
  const { generatedAt, totalTechniques, coveredTechniques, coveragePercent, matrix, tacticBreakdown } = matrixReport;
  const partialTechniques = matrixReport.partialTechniques ?? matrix.filter(m => m.status === 'PARTIAL').length;
  const partialOrFullPercent = matrixReport.partialOrFullPercent ?? coveragePercent;

  let md = `# 🛡️ MITRE ATT&CK® Detection & Simulation Coverage Report\n\n`;
  md += `**Generated**: ${generatedAt}  \n`;
  md += `**FULL Coverage** (simulated AND sensor mapped): ${coveragePercent}% (${coveredTechniques}/${totalTechniques} Core Techniques)  \n`;
  md += `**PARTIAL Coverage** (simulated XOR sensor mapped): ${partialTechniques}/${totalTechniques} techniques; FULL-or-PARTIAL: ${partialOrFullPercent}%  \n`;
  md += `_${matrixReport.sensorStateNote || 'Module sensors are registered, not verified running; scanner entries are binaries available on PATH.'}_\n\n`;

  md += `### 📊 Coverage by Tactic (FULL only; PARTIAL shown separately)\n\n`;
  md += `| Tactic | FULL / Total | FULL % | PARTIAL |\n`;
  md += `| :--- | :--- | :--- | :--- |\n`;
  for (const [tactic, data] of Object.entries(tacticBreakdown)) {
    if (data.total > 0) {
      md += `| **${tactic}** | ${data.covered} / ${data.total} | ${data.percent}% | ${data.partial ?? 0} |\n`;
    }
  }

  md += `\n### 🎯 Detailed Technique Coverage & Sensor Mapping\n\n`;
  md += `| Technique ID | Name | Tactic | Simulation Playbook | Sensors (registered/available; running unverified unless noted) | Status |\n`;
  md += `| :--- | :--- | :--- | :--- | :--- | :--- |\n`;

  for (const item of matrix) {
    const statusIcon = item.status === 'FULL' ? '🟢 FULL' : item.status === 'PARTIAL' ? '🟡 PARTIAL' : '🔴 GAP';
    const playbookStr = item.playbook || '*(None)*';
    const sensorsStr = item.sensorDetails?.length > 0
      ? item.sensorDetails.map(s => `${s.name} (${s.state})`).join(', ')
      : item.sensors.length > 0 ? item.sensors.join(', ') : '*(None)*';
    md += `| **${item.id}** | ${item.name} | ${item.tactic} | \`${playbookStr}\` | ${sensorsStr} | ${statusIcon} |\n`;
  }

  const gaps = matrix.filter(m => m.status === 'GAP');
  if (gaps.length > 0) {
    md += `\n### ⚠️ Detection Gaps & Recommendations\n\n`;
    for (const gap of gaps) {
      md += `- **${gap.id}: ${gap.name} (${gap.tactic})**: No simulation playbook or registered/available sensor mapped. Consider deploying complementary sensors or authoring a custom simulation playbook.\n`;
    }
  }

  return md;
}

/**
 * Generate and save signed MITRE coverage report
 * @param {Object} [options]
 * @returns {Promise<Object>}
 */
export async function saveMitreReport(options = {}) {
  await ensureVigilanteConfig();
  const matrix = generateMitreCoverageMatrix(options);
  const markdown = generateMitreMarkdownReport(matrix);

  const reportId = `mitre-${Date.now()}`;
  try {
    await saveEvidenceFile('mitre', 'coverage', `${reportId}.json`, JSON.stringify(matrix, null, 2));
    await saveEvidenceFile('mitre', 'coverage', `${reportId}.md`, markdown);
    await autoSignIfConfigured(path.join(getHostEvidenceDir('mitre', 'coverage'), `${reportId}.md`));
  } catch (err) {
    logger.warn('MITRE', `Failed to save signed report evidence: ${err.message}`);
  }

  return { matrix, markdown, reportId };
}
