import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import { logger } from '../utils/logger.js';

const SEVERITY_RANK = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1
};

/**
 * Scan a single Kubernetes or Dockerfile content for security misconfigurations
 * Supports both (content, filePath) and (filePath, content)
 * @param {string} arg1
 * @param {string} arg2
 * @returns {Array<Object>} Findings
 */
export function auditFileContent(arg1, arg2) {
  let content;
  let filePath;

  if (typeof arg1 === 'string' && (arg1.endsWith('.yaml') || arg1.endsWith('.yml') || arg1.toLowerCase().includes('dockerfile')) && typeof arg2 === 'string') {
    filePath = arg1;
    content = arg2;
  } else {
    content = String(arg1 || '');
    filePath = String(arg2 || 'manifest.yaml');
  }

  const findings = [];
  const fileName = path.basename(filePath).toLowerCase();

  // Heuristic text matching, NOT a YAML/Dockerfile parse. Full-line
  // comments are stripped (line count preserved for line numbers) and
  // key/value spacing variants are matched, which removes the common
  // false positives/negatives, but residual limits remain: YAML
  // anchors/aliases and merge keys are not resolved, values built by
  // templating are invisible, inline trailing comments and quoted
  // strings can still match, and multi-stage Dockerfile stage scoping
  // for USER is approximated by "last USER wins". Findings are labeled
  // heuristic so consumers do not treat them as parse-verified.
  const lines = content.split('\n').map(l => (/^\s*#/.test(l) ? '' : l));
  const stripped = lines.join('\n');
  const lineOf = (regex) => {
    const idx = lines.findIndex(l => regex.test(l));
    return idx >= 0 ? idx + 1 : null;
  };

  const addFinding = (ruleId, title, severity, description, remediation, line = null) => {
    findings.push({
      id: ruleId,
      ruleId,
      title,
      severity,
      file: filePath,
      line,
      description,
      remediation,
      heuristic: true,
      detectionMethod: 'heuristic-text-match (comments stripped; not a YAML/Dockerfile parse; anchors/aliases unresolved)'
    });
  };

  // 1. Dockerfile checks (instruction lines only)
  if (fileName.includes('dockerfile')) {
    const instructions = lines
      .map((l, i) => ({ text: l.trim(), line: i + 1 }))
      .filter(x => x.text.length > 0);
    const ofKind = (kind) => instructions.filter(x => new RegExp(`^${kind}\\b`, 'i').test(x.text));

    // Last USER instruction wins in Docker; an early root later
    // overridden by a non-root USER is not a finding.
    const users = ofKind('USER').map(x => ({ value: x.text.replace(/^USER\s+/i, '').trim().split(/\s+/)[0], line: x.line }));
    const lastUser = users[users.length - 1];
    const lastUserName = lastUser ? lastUser.value.split(':')[0] : null;
    if (!lastUser || lastUserName === 'root' || lastUserName === '0') {
      addFinding(
        'VIGIL-DOCKER-001',
        'Container Runs as Root User',
        'HIGH',
        'Dockerfile runs with root privileges or lacks a non-root USER instruction.',
        'Add a dedicated non-root user via `USER 10001` or create user with adduser.',
        lastUser ? lastUser.line : null
      );
    }
    const envSecret = ofKind('ENV').find(x => /(PASSWORD|SECRET|KEY|TOKEN)\s*=/i.test(x.text));
    if (envSecret) {
      addFinding(
        'VIGIL-DOCKER-002',
        'Hardcoded Secret in Environment Variable',
        'CRITICAL',
        'Plaintext secret or credential hardcoded into Dockerfile ENV instruction.',
        'Inject secrets at runtime using Kubernetes Secrets or volume mounts.',
        envSecret.line
      );
    }
    const badFrom = ofKind('FROM').find(x => {
      const image = x.text.replace(/^FROM\s+(--\S+\s+)*/i, '').trim().split(/\s+/)[0] || '';
      if (!image || image === 'scratch' || image.includes('$')) return false;
      if (image.includes('@')) return false; // digest-pinned
      const lastSegment = image.split('/').pop();
      if (!lastSegment.includes(':')) return true; // untagged
      return /:latest$/i.test(image);
    });
    if (badFrom) {
      addFinding(
        'VIGIL-DOCKER-003',
        'Image Uses Latest or Untagged Version',
        'MEDIUM',
        'Base image relies on mutable :latest tag rather than an immutable SHA256 digest or semver tag.',
        'Pin specific image digests or version tags (e.g. node:20-alpine).',
        badFrom.line
      );
    }
    const badRun = ofKind('RUN').find(x => /\bsudo\b/.test(x.text) || /\bchmod\s+(?:-\S+\s+)*0?777\b/.test(x.text));
    if (badRun) {
      addFinding(
        'VIGIL-DOCKER-004',
        'Dangerous Privileges or Sudo in RUN Command',
        'HIGH',
        'Dockerfile grants world-writable permissions or installs/invokes sudo.',
        'Avoid sudo in containers and restrict permissions to 0755 or 0700.',
        badRun.line
      );
    }
    const badAdd = ofKind('ADD').find(x => /^ADD\s+(?:--\S+\s+)*https?:\/\//i.test(x.text));
    if (badAdd) {
      addFinding(
        'VIGIL-DOCKER-005',
        'Insecure Remote ADD Instruction',
        'MEDIUM',
        'ADD instruction downloads from remote URL without checksum verification.',
        'Use curl with hash verification or COPY pre-downloaded assets instead.',
        badAdd.line
      );
    }
  }

  // 2. Kubernetes YAML Manifest checks. Anchored key matches with
  // spacing variants (privileged:true, privileged : true, flow style
  // {privileged: true}, quoted keys/values) on comment-stripped lines.
  if (fileName.endsWith('.yaml') || fileName.endsWith('.yml')) {
    const keyTrue = (key) => new RegExp(`(^|[\\s{,\\-])["']?${key}["']?\\s*:\\s*["']?(?:true|True|TRUE)["']?(?=[\\s},#]|$)`);
    const privilegedRe = keyTrue('privileged');
    if (privilegedRe.test(stripped)) {
      addFinding(
        'VIGIL-K8S-001',
        'Privileged Container Execution Enabled',
        'CRITICAL',
        'Container securityContext has privileged: true, allowing complete host takeover and kernel escapes.',
        'Disable privileged mode: set `securityContext.privileged: false`.',
        lineOf(privilegedRe)
      );
    }
    const runAsRootRe = /(^|[\s{,\-])["']?runAsUser["']?\s*:\s*["']?0["']?(?=[\s},#]|$)/;
    const runAsNonRootFalseRe = /(^|[\s{,\-])["']?runAsNonRoot["']?\s*:\s*["']?(?:false|False|FALSE)["']?(?=[\s},#]|$)/;
    if (runAsRootRe.test(stripped) || runAsNonRootFalseRe.test(stripped)) {
      addFinding(
        'VIGIL-K8S-002',
        'Workload Configured to Run as Root User',
        'HIGH',
        'Pod or container specifies runAsUser: 0 or explicit root privileges.',
        'Configure `securityContext.runAsNonRoot: true` and specify a non-zero UID.',
        lineOf(runAsRootRe) ?? lineOf(runAsNonRootFalseRe)
      );
    }
    const hostNsRe = new RegExp(`(^|[\\s{,\\-])["']?(?:hostNetwork|hostPID|hostIPC)["']?\\s*:\\s*["']?(?:true|True|TRUE)["']?(?=[\\s},#]|$)`);
    if (hostNsRe.test(stripped)) {
      addFinding(
        'VIGIL-K8S-003',
        'Host Namespace Sharing Enabled (hostNetwork/hostPID)',
        'HIGH',
        'Pod shares node host namespaces, allowing inspection of node processes and traffic.',
        'Remove hostNetwork, hostPID, and hostIPC directives.',
        lineOf(hostNsRe)
      );
    }
    const apeRe = keyTrue('allowPrivilegeEscalation');
    if (apeRe.test(stripped)) {
      addFinding(
        'VIGIL-K8S-004',
        'Privilege Escalation Allowed in Container',
        'HIGH',
        'Container process can gain more privileges than its parent via setuid binaries.',
        'Set `securityContext.allowPrivilegeEscalation: false`.',
        lineOf(apeRe)
      );
    }
    if (!/^\s*limits\s*:/m.test(stripped) || !/^\s*requests\s*:/m.test(stripped)) {
      addFinding(
        'VIGIL-K8S-005',
        'Missing CPU/Memory Resource Limits',
        'LOW',
        'Workload does not define resource limits, making the node vulnerable to noisy neighbors and DoS.',
        'Specify explicit `resources.limits` and `resources.requests` for cpu and memory.'
      );
    }
  }

  return findings;
}

/**
 * Format findings into SARIF v2.1.0 format for GitHub Code Scanning
 * @param {Array<Object>} findings
 * @returns {Object} SARIF JSON
 */
export function generateSarifReport(findings = []) {
  // Deduplicate rules
  const ruleMap = new Map();
  for (const f of findings) {
    if (!ruleMap.has(f.ruleId || f.id)) {
      ruleMap.set(f.ruleId || f.id, {
        id: f.ruleId || f.id,
        name: f.title,
        shortDescription: { text: f.title },
        fullDescription: { text: f.description },
        defaultConfiguration: {
          level: (f.severity === 'CRITICAL' || f.severity === 'HIGH') ? 'error' : 'warning'
        }
      });
    }
  }

  return {
    version: '2.1.0',
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    runs: [
      {
        tool: {
          driver: {
            name: 'vigilante-audit',
            version: '0.1.0',
            rules: Array.from(ruleMap.values())
          }
        },
        results: findings.map(f => ({
          ruleId: f.ruleId || f.id,
          level: (f.severity === 'CRITICAL' || f.severity === 'HIGH') ? 'error' : 'warning',
          message: { text: `${f.title}: ${f.remediation}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file || 'manifest.yaml' },
                region: f.line ? { startLine: f.line } : undefined
              }
            }
          ]
        }))
      }
    ]
  };
}

/**
 * Run a shift-left security audit across a target directory or file
 * @param {string} targetPath - Directory or file path to audit
 * @param {Object} [options]
 * @param {string} [options.failOn='HIGH'] - Severity threshold to fail gate
 * @returns {Promise<Object>}
 */
export async function runPipelineAudit(targetPath = '.', options = {}) {
  // Unknown failOn is a configuration error, not a silent HIGH gate:
  // a typo must not quietly change CI semantics.
  const failOnRaw = options.failOn ?? 'HIGH';
  const failOn = String(failOnRaw).toUpperCase();
  const failThreshold = SEVERITY_RANK[failOn.toLowerCase()];
  if (failThreshold === undefined) {
    throw new Error(`Unknown failOn severity '${failOnRaw}': expected one of CRITICAL, HIGH, MEDIUM, LOW`);
  }
  const absPath = path.resolve(process.cwd(), targetPath);

  if (!fsSync.existsSync(absPath)) {
    throw new Error(`Target audit path not found: ${targetPath}`);
  }

  // Walk bounds: a caller-controlled tree must not OOM/hang the tool.
  const maxFileSizeBytes = options.maxFileSizeBytes ?? 2 * 1024 * 1024;
  const maxFiles = options.maxFiles ?? 5000;
  const maxDepth = options.maxDepth ?? 32;
  const maxEntries = options.maxEntries ?? 50000;

  const allFindings = [];
  let filesScanned = 0;
  let entriesVisited = 0;
  let filesSkippedTooLarge = 0;
  let entriesSkippedOutsideTarget = 0;
  let truncated = false;
  const truncationReasons = [];
  const markTruncated = (reason) => {
    truncated = true;
    if (!truncationReasons.includes(reason)) truncationReasons.push(reason);
  };

  // Containment root: every scanned entry's realpath must stay under
  // the target's realpath, so symlinks escaping the target are not
  // followed. (An explicitly named symlink target is the root itself.)
  const rootReal = await fs.realpath(absPath);
  const isContained = (real) => real === rootReal || real.startsWith(rootReal + path.sep);

  // Track real paths already visited: cyclic/diamond links neither
  // abort the audit nor double-count a file.
  const visitedRealPaths = new Set();

  async function walk(current, depth) {
    if (depth > maxDepth) { markTruncated(`maxDepth ${maxDepth} exceeded`); return; }
    if (++entriesVisited > maxEntries) { markTruncated(`maxEntries ${maxEntries} exceeded`); return; }
    let real;
    try {
      real = await fs.realpath(current);
    } catch {
      return; // dangling symlink or unreadable entry: skip it, don't abort the audit
    }
    if (!isContained(real)) { entriesSkippedOutsideTarget++; return; }
    if (visitedRealPaths.has(real)) return;
    visitedRealPaths.add(real);

    let stat;
    try {
      stat = await fs.stat(current);
    } catch {
      return;
    }
    if (stat.isFile()) {
      const base = path.basename(current).toLowerCase();
      if (base.endsWith('.yaml') || base.endsWith('.yml') || base.includes('dockerfile')) {
        if (filesScanned >= maxFiles) { markTruncated(`maxFiles ${maxFiles} exceeded`); return; }
        if (stat.size > maxFileSizeBytes) {
          filesSkippedTooLarge++;
          markTruncated(`file larger than maxFileSizeBytes ${maxFileSizeBytes} skipped: ${current}`);
          return;
        }
        filesScanned++;
        const raw = await fs.readFile(current, 'utf8');
        const f = auditFileContent(current, raw);
        allFindings.push(...f);
      }
    } else if (stat.isDirectory()) {
      let entries;
      try {
        entries = await fs.readdir(current);
      } catch {
        return;
      }
      for (const e of entries) {
        if (e === 'node_modules' || e === '.git' || e === '.gitnexus') continue;
        await walk(path.join(current, e), depth + 1);
      }
    }
  }

  await walk(absPath, 0);

  // Calculate summary counts
  const summary = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0
  };

  let failed = false;

  for (const f of allFindings) {
    const sev = (f.severity || 'LOW').toUpperCase();
    if (summary[sev] !== undefined) {
      summary[sev]++;
    }
    const rank = SEVERITY_RANK[sev.toLowerCase()] || 1;
    if (rank >= failThreshold) {
      failed = true;
    }
  }

  // Fail closed: an incomplete scan (caps hit / oversized file skipped)
  // is not a passing gate.
  const complete = !truncated;
  if (!complete) failed = true;

  const sarif = generateSarifReport(allFindings);

  return {
    targetPath: absPath,
    scannedAt: new Date().toISOString(),
    filesScanned,
    failed,
    passed: !failed,
    complete,
    truncated,
    truncationReasons,
    filesSkippedTooLarge,
    entriesSkippedOutsideTarget,
    limits: { maxFileSizeBytes, maxFiles, maxDepth, maxEntries },
    heuristic: true,
    heuristicNotice: 'Findings are heuristic text matches (comments stripped, spacing variants matched), not a YAML/Dockerfile parse: anchors/aliases/merge keys are unresolved and templated values are invisible.',
    failThreshold: failOn,
    findingsCount: allFindings.length,
    summary,
    severityCounts: summary,
    findings: allFindings,
    sarif
  };
}
