/**
 * Self-Healing Auto-Remediator ("Auto-Patch & Pull Request Engine")
 * Analyzes findings from Shift-Left Audit (VIGIL-K8S-*, VIGIL-DOCKER-*) and KSPM (PSS).
 * Generates unified code diffs, applies patches, and prepares Git PR scripts.
 *
 * Scope discipline (B-20): a fix fires only for its own rule, an explicit
 * `finding.fixes` list, or an explicit hardening bundle
 * (`finding.bundle: true | 'hardening' | 'all'`). The claimed state is
 * verified in the content first — a rule whose condition is absent (or
 * already remediated) changes nothing, and `modified` is set only when
 * the output actually differs.
 *
 * Rule-id note: audit.js and the historical remediation mapping disagree
 * on VIGIL-K8S-003/004 and VIGIL-DOCKER-001/003 (audit: K8S-003=host
 * namespaces, K8S-004=privilege escalation, K8S-005=limits,
 * DOCKER-001=root USER, DOCKER-003=:latest; legacy remediation/tests:
 * K8S-003=:latest, K8S-004=limits, DOCKER-001=:latest, DOCKER-003=root).
 * Ambiguous ids are disambiguated by the finding's title/message/
 * description/remediation text, falling back to whichever claimed state
 * is actually present in the content.
 */

import fs from 'node:fs/promises';
import { constants as fsConstants } from 'node:fs';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { load as yamlLoad, dump as yamlDump } from 'js-yaml';
import { logger } from '../utils/logger.js';
import { shDoubleQuoteEscape, resolvePathInside } from './config.js';

const isPlainObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

function findingText(finding) {
  return [finding.title, finding.message, finding.description, finding.remediation]
    .filter(v => typeof v === 'string')
    .join(' ')
    .toLowerCase();
}

function isBundle(finding) {
  return finding.bundle === true || finding.bundle === 'hardening' || finding.bundle === 'all'
    || finding.applyAll === true || finding.remediationBundle === true;
}

const FIX_ALIASES = {
  limits: 'limits', resources: 'limits', resourceLimits: 'limits',
  privileged: 'privileged',
  root: 'root', runAsRoot: 'root', nonRoot: 'root',
  privilegeEscalation: 'privilegeEscalation', allowPrivilegeEscalation: 'privilegeEscalation',
  hostNamespaces: 'hostNamespaces', hostNamespace: 'hostNamespaces',
  imageTag: 'imageTag', latestTag: 'imageTag', pinImage: 'imageTag',
  securityContext: 'securityContext', hardening: 'securityContext',
  dockerUser: 'dockerUser', user: 'dockerUser',
  baseImageTag: 'baseImageTag', baseImage: 'baseImageTag'
};

function explicitFixes(finding) {
  if (!Array.isArray(finding.fixes)) return null;
  const out = new Set();
  for (const f of finding.fixes) {
    const mapped = FIX_ALIASES[f];
    if (!mapped) throw new Error(`Unknown remediation fix '${f}' in finding.fixes`);
    out.add(mapped);
  }
  return out;
}

/** Which k8s fixes a finding asks for. 'k8s003'/'k8s004' = resolve from content. */
function requestedK8sFixes(finding, ruleId) {
  const explicit = explicitFixes(finding);
  if (explicit) return explicit;
  if (isBundle(finding)) return new Set(['limits', 'securityContext', 'hostNamespaces', 'imageTag']);
  const text = findingText(finding);
  switch (ruleId) {
    case 'VIGIL-K8S-001':
    case 'PSS-PRIVILEGED-CONTAINER':
      return new Set(['privileged']);
    case 'VIGIL-K8S-002':
    case 'PSS-RUN-AS-ROOT':
      return new Set(['root']);
    case 'PSS-HOST-NAMESPACE':
      return new Set(['hostNamespaces']);
    case 'PSS-ALLOW-PRIVILEGE-ESCALATION':
      return new Set(['privilegeEscalation']);
    case 'VIGIL-K8S-005':
      return new Set(['limits']);
    case 'VIGIL-K8S-003':
      if (/host\s?namespace|hostnetwork|hostpid|hostipc/.test(text)) return new Set(['hostNamespaces']);
      if (/latest|image|tag|digest|unpinned/.test(text)) return new Set(['imageTag']);
      return new Set(['k8s003-auto']);
    case 'VIGIL-K8S-004':
      if (/limit|resource/.test(text)) return new Set(['limits']);
      if (/privilege\s?escalation|allowprivilegeescalation/.test(text)) return new Set(['privilegeEscalation']);
      return new Set(['k8s004-auto']);
    default:
      if (/PRIVILEGED/.test(ruleId)) return new Set(['privileged']);
      return new Set();
  }
}

/** Which Dockerfile fixes a finding asks for. 'docker-auto' = resolve from content. */
function requestedDockerFixes(finding, ruleId) {
  const explicit = explicitFixes(finding);
  if (explicit) return explicit;
  if (isBundle(finding)) return new Set(['dockerUser', 'baseImageTag']);
  const text = findingText(finding);
  const wantsLatest = /latest|base image|unpinned|digest/.test(text);
  const wantsRoot = /root|user/.test(text);
  if (ruleId === 'VIGIL-DOCKER-001' || ruleId === 'VIGIL-DOCKER-003') {
    if (wantsLatest && !wantsRoot) return new Set(['baseImageTag']);
    if (wantsRoot && !wantsLatest) return new Set(['dockerUser']);
    return new Set(['docker-auto']);
  }
  return new Set();
}

/** Image reference classification: 'digest' | 'latest' | 'untagged' | 'tagged'. */
function classifyImage(image) {
  if (typeof image !== 'string' || image.trim() === '') return 'untagged';
  const ref = image.trim();
  if (ref.includes('@')) return 'digest';
  const lastSegment = ref.slice(ref.lastIndexOf('/') + 1);
  const colon = lastSegment.lastIndexOf(':');
  if (colon === -1) return 'untagged';
  return lastSegment.slice(colon + 1) === 'latest' ? 'latest' : 'tagged';
}

function imageTagNote(image) {
  const kind = classifyImage(image);
  if (kind === 'latest' || kind === 'untagged') {
    // No digest can be computed here (no registry access); never fabricate one.
    return `Image '${image}' ${kind === 'latest' ? 'uses the mutable :latest tag' : 'has no tag (implicit :latest)'}: resolve its digest (docker buildx imagetools inspect ${image}) and pin it manually — no digest was fabricated.`;
  }
  return null;
}

/** Collect pod specs from a workload doc (incl. Job/CronJob/List). */
function collectPodSpecs(doc, out = []) {
  if (!isPlainObject(doc)) return out;
  if (doc.kind === 'List' && Array.isArray(doc.items)) {
    for (const item of doc.items) collectPodSpecs(item, out);
    return out;
  }
  let podSpec = null;
  if (doc.kind === 'Pod') podSpec = doc.spec;
  else if (doc.kind === 'CronJob') podSpec = doc.spec?.jobTemplate?.spec?.template?.spec;
  else if (['Deployment', 'StatefulSet', 'DaemonSet', 'ReplicaSet', 'Job'].includes(doc.kind)) {
    podSpec = doc.spec?.template?.spec;
  }
  if (isPlainObject(podSpec)) out.push(podSpec);
  return out;
}

const CONTAINER_LISTS = ['containers', 'initContainers', 'ephemeralContainers'];

function patchK8s(finding, ruleId, fileContent) {
  const notes = [];
  let doc;
  try {
    doc = yamlLoad(fileContent);
  } catch (err) {
    logger.warn('REMEDIATION', `YAML parse failed for remediation: ${err.message}`);
    return { patchedContent: fileContent, modified: false, description: `No modifications required: YAML parse failed (${err.message})` };
  }
  const podSpecs = collectPodSpecs(doc);
  if (podSpecs.length === 0) {
    return { patchedContent: fileContent, modified: false, description: `No modifications required: no supported pod spec found (kind '${doc?.kind ?? 'unknown'}')` };
  }

  const containers = [];
  for (const podSpec of podSpecs) {
    for (const listName of CONTAINER_LISTS) {
      if (Array.isArray(podSpec[listName])) {
        for (const c of podSpec[listName]) if (isPlainObject(c)) containers.push({ container: c, podSpec, listName });
      }
    }
  }
  if (containers.length === 0) {
    return { patchedContent: fileContent, modified: false, description: 'No modifications required: pod spec has no containers, initContainers, or ephemeralContainers' };
  }

  const requested = requestedK8sFixes(finding, ruleId);
  // Resolve ambiguous legacy/audit ids from verified content state.
  if (requested.has('k8s003-auto')) {
    requested.delete('k8s003-auto');
    if (podSpecs.some(p => p.hostNetwork === true || p.hostPID === true || p.hostIPC === true)) {
      requested.add('hostNamespaces');
    } else {
      requested.add('imageTag');
    }
  }
  if (requested.has('k8s004-auto')) {
    requested.delete('k8s004-auto');
    if (containers.some(({ container }) => container.securityContext?.allowPrivilegeEscalation === true)) {
      requested.add('privilegeEscalation');
    } else {
      requested.add('limits');
    }
  }
  if (requested.size === 0) {
    return { patchedContent: fileContent, modified: false, description: `No modifications required: no auto-remediation is defined for rule '${ruleId || '(none)'}' (pass finding.bundle or finding.fixes to opt in)` };
  }

  let modified = false;
  const counts = { limits: 0, privileged: 0, root: 0, privilegeEscalation: 0, securityContext: 0, hostNamespaces: 0 };
  const setField = (obj, key, value) => {
    if (obj[key] !== value) { obj[key] = value; modified = true; return true; }
    return false;
  };

  if (requested.has('hostNamespaces')) {
    for (const podSpec of podSpecs) {
      for (const key of ['hostNetwork', 'hostPID', 'hostIPC']) {
        if (podSpec[key] === true) { delete podSpec[key]; modified = true; counts.hostNamespaces++; }
      }
    }
    notes.push(counts.hostNamespaces > 0
      ? `Removed ${counts.hostNamespaces} host-namespace setting(s) (hostNetwork/hostPID/hostIPC).`
      : 'Verified: no hostNetwork/hostPID/hostIPC is enabled; nothing to remove.');
  }

  for (const { container, podSpec } of containers) {
    if (requested.has('limits')) {
      if (container.resources !== undefined && !isPlainObject(container.resources)) {
        notes.push(`Container '${container.name ?? '?'}': resources is not a mapping; left untouched.`);
      } else {
        container.resources = container.resources || {};
        let changed = false;
        if (!isPlainObject(container.resources.limits)) {
          if (container.resources.limits === undefined) {
            container.resources.limits = { cpu: '500m', memory: '512Mi' };
            changed = true;
          }
        }
        if (!isPlainObject(container.resources.requests) && container.resources.requests === undefined) {
          container.resources.requests = { cpu: '100m', memory: '128Mi' };
          changed = true;
        }
        if (changed) { modified = true; counts.limits++; }
      }
    }

    const wantsSc = requested.has('securityContext') || requested.has('privileged')
      || requested.has('root') || requested.has('privilegeEscalation');
    if (wantsSc) {
      if (container.securityContext !== undefined && !isPlainObject(container.securityContext)) {
        notes.push(`Container '${container.name ?? '?'}': securityContext is not a mapping; left untouched.`);
      } else {
        const sc = container.securityContext || (container.securityContext = {});
        let changed = false;
        if (requested.has('securityContext')) {
          changed = setField(sc, 'privileged', false) || changed;
          changed = setField(sc, 'allowPrivilegeEscalation', false) || changed;
          changed = setField(sc, 'readOnlyRootFilesystem', true) || changed;
          changed = setField(sc, 'runAsNonRoot', true) || changed;
          if (sc.runAsUser === undefined || sc.runAsUser === 0) changed = setField(sc, 'runAsUser', 10001) || changed;
          if (!isPlainObject(sc.capabilities)) { sc.capabilities = {}; changed = true; modified = true; }
          if (!(Array.isArray(sc.capabilities.drop) && sc.capabilities.drop.length === 1 && sc.capabilities.drop[0] === 'ALL')) {
            sc.capabilities.drop = ['ALL'];
            changed = true;
            modified = true;
          }
          if (changed) counts.securityContext++;
        }
        if (requested.has('privileged') && sc.privileged === true) {
          changed = setField(sc, 'privileged', false) || changed;
          counts.privileged++;
        }
        if (requested.has('privilegeEscalation') && sc.allowPrivilegeEscalation !== false) {
          changed = setField(sc, 'allowPrivilegeEscalation', false) || changed;
          counts.privilegeEscalation++;
        }
        if (requested.has('root')) {
          const podSc = isPlainObject(podSpec.securityContext) ? podSpec.securityContext : {};
          const effectiveUser = sc.runAsUser ?? podSc.runAsUser;
          const effectiveNonRoot = sc.runAsNonRoot ?? podSc.runAsNonRoot;
          const alreadyNonRoot = (typeof effectiveUser === 'number' && effectiveUser > 0)
            || (effectiveNonRoot === true && effectiveUser !== 0);
          if (!alreadyNonRoot) {
            changed = setField(sc, 'runAsNonRoot', true) || changed;
            if (sc.runAsUser === undefined || sc.runAsUser === 0) {
              changed = setField(sc, 'runAsUser', 10001) || changed;
            }
            if (changed) counts.root++;
          }
        }
        // Drop an empty securityContext we created but did not change.
        if (!changed && Object.keys(sc).length === 0) delete container.securityContext;
      }
    }

    if (requested.has('imageTag') && container.image) {
      const note = imageTagNote(container.image);
      if (note) notes.push(note);
    }
  }

  if (requested.has('limits')) {
    notes.unshift(counts.limits > 0
      ? `Injected standard CPU and memory requests/limits into ${counts.limits} container(s) missing them.`
      : 'Verified: every container already defines resource limits/requests; nothing injected.');
  }
  if (requested.has('securityContext')) {
    notes.push(counts.securityContext > 0
      ? `Hardened container securityContext (readOnlyRootFilesystem, drop ALL capabilities, non-root) in ${counts.securityContext} container(s).`
      : 'Verified: container securityContext already matches the hardening bundle; nothing changed.');
  }
  if (requested.has('privileged')) {
    notes.push(counts.privileged > 0
      ? `Set privileged: false on ${counts.privileged} container(s) that were privileged.`
      : 'Verified: no container is privileged; nothing changed.');
  }
  if (requested.has('privilegeEscalation')) {
    notes.push(counts.privilegeEscalation > 0
      ? `Set allowPrivilegeEscalation: false on ${counts.privilegeEscalation} container(s).`
      : 'Verified: allowPrivilegeEscalation is already false everywhere; nothing changed.');
  }
  if (requested.has('root')) {
    notes.push(counts.root > 0
      ? `Set runAsNonRoot/runAsUser 10001 on ${counts.root} container(s) that ran as root or left it unspecified.`
      : 'Verified: every container already runs as non-root; nothing changed.');
  }
  if (requested.has('imageTag') && !notes.some(n => n.includes('pin it manually'))) {
    notes.push('Verified: no container image uses :latest or an untagged reference; nothing to pin.');
  }

  return {
    patchedContent: modified ? yamlDump(doc) : fileContent,
    modified,
    description: [...new Set(notes)].join(' ') || 'No modifications required'
  };
}

const FROM_RE = /^\s*FROM\s+(?:--\S+\s+)*(\S+)/i;
const USER_RE = /^\s*USER\s+(\S+)/i;
const CMD_RE = /^\s*(?:CMD|ENTRYPOINT)\b/i;

function isRootUser(value) {
  const user = String(value).split(':')[0].replace(/^["']|["']$/g, '');
  return user === '0' || user.toLowerCase() === 'root';
}

function patchDockerfile(finding, ruleId, fileContent) {
  const lines = fileContent.split('\n');
  const fromIdx = [];
  lines.forEach((line, i) => { if (FROM_RE.test(line)) fromIdx.push(i); });
  if (fromIdx.length === 0) {
    return { patchedContent: fileContent, modified: false, description: 'No modifications required: no FROM instruction found, so there is no final stage to patch' };
  }
  const finalStageStart = fromIdx[fromIdx.length - 1];

  const requested = requestedDockerFixes(finding, ruleId);
  if (requested.has('docker-auto')) {
    requested.delete('docker-auto');
    // Audit-canonical reading first, verified against content.
    const finalFrom = lines[finalStageStart].match(FROM_RE)[1];
    const finalUsers = [];
    for (let i = finalStageStart + 1; i < lines.length; i++) {
      const m = lines[i].match(USER_RE);
      if (m) finalUsers.push(m[1]);
    }
    const runsAsRoot = finalUsers.length === 0 || isRootUser(finalUsers[finalUsers.length - 1]);
    if (ruleId === 'VIGIL-DOCKER-001') {
      requested.add(runsAsRoot ? 'dockerUser' : 'baseImageTag');
    } else {
      requested.add(classifyImage(finalFrom) === 'latest' || classifyImage(finalFrom) === 'untagged'
        ? 'baseImageTag'
        : 'dockerUser');
    }
  }
  if (requested.size === 0) {
    return { patchedContent: fileContent, modified: false, description: `No modifications required: no auto-remediation is defined for rule '${ruleId || '(none)'}' (pass finding.bundle or finding.fixes to opt in)` };
  }

  const notes = [];
  let modified = false;

  if (requested.has('baseImageTag')) {
    let flagged = 0;
    for (const i of fromIdx) {
      const image = lines[i].match(FROM_RE)[1];
      if (classifyImage(image) === 'latest' || classifyImage(image) === 'untagged') {
        flagged++;
        notes.push(`Base image '${lines[i].trim()}' uses the mutable :latest tag (or no tag): resolve its digest (docker buildx imagetools inspect ${image}) and pin it manually — no digest was fabricated.`);
      }
    }
    if (flagged === 0) notes.push('Verified: no FROM uses :latest or an untagged reference; nothing to pin.');
  }

  if (requested.has('dockerUser')) {
    // Only the final stage's effective (last) USER decides the runtime
    // user; a USER in a builder stage or overridden by a later
    // `USER root` does not count.
    let lastUserIdx = -1;
    let lastUserValue = null;
    for (let i = finalStageStart + 1; i < lines.length; i++) {
      const m = lines[i].match(USER_RE);
      if (m) { lastUserIdx = i; lastUserValue = m[1]; }
    }
    if (lastUserValue !== null && !isRootUser(lastUserValue)) {
      notes.push(`Verified: final stage already runs as non-root USER ${lastUserValue}; nothing injected.`);
    } else {
      let insertIdx;
      if (lastUserIdx !== -1) {
        insertIdx = lastUserIdx + 1; // after the root USER so it wins
      } else {
        insertIdx = lines.length;
        for (let i = finalStageStart + 1; i < lines.length; i++) {
          if (CMD_RE.test(lines[i])) { insertIdx = i; break; }
        }
        // Appending after a trailing empty line would strand USER past EOF newline.
        if (insertIdx === lines.length && lines[lines.length - 1] === '') insertIdx = lines.length - 1;
      }
      lines.splice(insertIdx, 0, '# Added by Vigilante Auto-Remediator', 'USER 10001:10001');
      modified = true;
      notes.push(lastUserValue !== null
        ? `Final stage ran as root (USER ${lastUserValue}); injected non-root USER 10001:10001 after it.`
        : 'Final stage had no USER instruction; injected non-root USER 10001:10001.');
    }
  }

  return {
    patchedContent: modified ? lines.join('\n') : fileContent,
    modified,
    description: [...new Set(notes)].join(' ') || 'No modifications required'
  };
}

/**
 * Generate a patch for a specific finding in Kubernetes or Dockerfile content
 * @param {Object} finding e.g. { ruleId: 'VIGIL-K8S-005', title, message }
 *   Opt into the full hardening bundle with `bundle: true`, or name
 *   individual fixes with `fixes: ['limits', 'securityContext', ...]`.
 * @param {string} fileContent Raw content of file
 * @param {string} [fileType='yaml'] 'yaml'/'k8s' or 'dockerfile'
 * @returns {Object} { patchedContent, modified: boolean, description: string }
 */
export function generatePatchForFinding(finding, fileContent, fileType = 'yaml') {
  if (!isPlainObject(finding)) throw new TypeError('finding must be an object');
  if (typeof fileContent !== 'string') throw new TypeError('fileContent must be a string');
  const ruleId = String(finding.ruleId || finding.id || '');
  if (fileType === 'yaml' || fileType === 'k8s') return patchK8s(finding, ruleId, fileContent);
  if (fileType === 'dockerfile') return patchDockerfile(finding, ruleId, fileContent);
  return { patchedContent: fileContent, modified: false, description: `No modifications required: unsupported fileType '${fileType}'` };
}

function sanitizeDiffFileName(fileName) {
  const cleaned = String(fileName ?? 'manifest.yaml').replace(/[\u0000-\u001f\u007f]/g, '?');
  return cleaned === '' ? 'manifest.yaml' : cleaned;
}

function splitLines(text) {
  const lines = String(text).split('\n');
  const endsWithNewline = lines.length > 1 && lines[lines.length - 1] === '';
  if (endsWithNewline) lines.pop();
  return { lines, endsWithNewline };
}

/**
 * Real line-level unified diff (LCS after common prefix/suffix trim;
 * oversized middles degrade to a coarse delete-all/add-all hunk, which
 * is still a valid diff). Deletions are shown, duplicate lines are
 * attributed by position, and the file name is control-char sanitized.
 */
export function generateUnifiedDiff(original, patched, fileName = 'manifest.yaml') {
  if (original === patched) return '';
  const name = sanitizeDiffFileName(fileName);
  const a = splitLines(original);
  const b = splitLines(patched);
  const aLines = a.lines;
  const bLines = b.lines;

  // Newline-only difference: identical lines, different final newline.
  if (aLines.length === bLines.length && aLines.every((l, i) => l === bLines[i])) {
    const diff = [`--- a/${name}`, `+++ b/${name}`, `@@ -1,${aLines.length} +1,${bLines.length} @@`];
    aLines.slice(0, -1).forEach(l => diff.push(` ${l}`));
    if (aLines.length > 0) {
      diff.push(`-${aLines[aLines.length - 1]}`);
      if (!a.endsWithNewline) diff.push('\\ No newline at end of file');
      diff.push(`+${bLines[bLines.length - 1]}`);
      if (!b.endsWithNewline) diff.push('\\ No newline at end of file');
    }
    return diff.join('\n');
  }

  let prefix = 0;
  while (prefix < aLines.length && prefix < bLines.length && aLines[prefix] === bLines[prefix]) prefix++;
  let suffix = 0;
  while (suffix < aLines.length - prefix && suffix < bLines.length - prefix
    && aLines[aLines.length - 1 - suffix] === bLines[bLines.length - 1 - suffix]) suffix++;

  const aMid = aLines.slice(prefix, aLines.length - suffix);
  const bMid = bLines.slice(prefix, bLines.length - suffix);

  const ops = []; // {type: ' '|'-'|'+', line}
  for (let i = 0; i < prefix; i++) ops.push({ type: ' ', line: aLines[i] });

  const MAX_CELLS = 2_000_000;
  if (aMid.length * bMid.length <= MAX_CELLS) {
    // LCS lengths table over the middle slices.
    const width = bMid.length + 1;
    const dp = new Uint32Array((aMid.length + 1) * width);
    for (let i = aMid.length - 1; i >= 0; i--) {
      for (let j = bMid.length - 1; j >= 0; j--) {
        dp[i * width + j] = aMid[i] === bMid[j]
          ? dp[(i + 1) * width + j + 1] + 1
          : Math.max(dp[(i + 1) * width + j], dp[i * width + j + 1]);
      }
    }
    let i = 0;
    let j = 0;
    while (i < aMid.length && j < bMid.length) {
      if (aMid[i] === bMid[j]) { ops.push({ type: ' ', line: aMid[i] }); i++; j++; }
      else if (dp[(i + 1) * width + j] >= dp[i * width + j + 1]) { ops.push({ type: '-', line: aMid[i] }); i++; }
      else { ops.push({ type: '+', line: bMid[j] }); j++; }
    }
    while (i < aMid.length) ops.push({ type: '-', line: aMid[i++] });
    while (j < bMid.length) ops.push({ type: '+', line: bMid[j++] });
  } else {
    for (const line of aMid) ops.push({ type: '-', line });
    for (const line of bMid) ops.push({ type: '+', line });
  }

  for (let i = aLines.length - suffix; i < aLines.length; i++) ops.push({ type: ' ', line: aLines[i] });

  const diff = [
    `--- a/${name}`,
    `+++ b/${name}`,
    `@@ -1,${aLines.length} +1,${bLines.length} @@`
  ];
  let lastAIdx = -1;
  let lastBIdx = -1;
  ops.forEach((op, idx) => {
    if (op.type !== '+') lastAIdx = idx;
    if (op.type !== '-') lastBIdx = idx;
  });
  ops.forEach((op, idx) => {
    diff.push(`${op.type}${op.line}`);
    if (idx === lastAIdx && !a.endsWithNewline && aLines.length > 0) {
      diff.push('\\ No newline at end of file');
    }
    if (idx === lastBIdx && idx !== lastAIdx && !b.endsWithNewline && bLines.length > 0) {
      diff.push('\\ No newline at end of file');
    }
  });
  return diff.join('\n');
}

function isInsideDir(realBase, realTarget) {
  return realTarget.startsWith(realBase + path.sep);
}

/**
 * Apply generated patches directly to file on disk.
 *
 * Containment is checked on real paths (B-16): the base directory and
 * the target (or its parent, for a create) are realpath'd, so a symlink
 * inside the base pointing outside is refused instead of followed. The
 * backup name carries random bytes and is created with `wx`, and an
 * existing target is written through an O_NOFOLLOW handle on its real
 * path, so a symlink swapped in after the check fails rather than
 * redirecting the write. (Residual TOCTOU on the parent directory
 * itself remains, as with any path-based check.)
 *
 * @param {string} filePath
 * @param {string} patchedContent
 * @param {Object} [options={}] { baseDir, backup }
 * @returns {Promise<{ filePath: string, applied: boolean, backupPath: string|null }>}
 */
export async function applyPatchToFile(filePath, patchedContent, options = {}) {
  if (typeof patchedContent !== 'string') throw new TypeError('patchedContent must be a string');
  const baseDir = options.baseDir || process.cwd();
  const targetPath = resolvePathInside(baseDir, filePath);
  const realBase = await fs.realpath(baseDir);

  let realTarget = null;
  let originalContent = null;
  try {
    realTarget = await fs.realpath(targetPath);
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }
  if (realTarget !== null) {
    if (!isInsideDir(realBase, realTarget)) {
      throw new Error(`Path '${filePath}' escapes its base directory '${realBase}' (symlink resolves outside)`);
    }
    const stat = await fs.stat(realTarget);
    if (!stat.isFile()) throw new Error(`Patch target '${filePath}' is not a regular file`);
    originalContent = await fs.readFile(realTarget, 'utf8');
  } else {
    const realParent = await fs.realpath(path.dirname(targetPath));
    if (realParent !== realBase && !isInsideDir(realBase, realParent)) {
      throw new Error(`Path '${filePath}' escapes its base directory '${realBase}' (parent symlink resolves outside)`);
    }
    realTarget = path.join(realParent, path.basename(targetPath));
  }

  const makeBackup = options.backup !== false;
  let backupPath = null;
  if (makeBackup && originalContent !== null) {
    backupPath = `${targetPath}.vigil-bak-${randomBytes(8).toString('hex')}`;
    await fs.writeFile(backupPath, originalContent, { encoding: 'utf8', flag: 'wx', mode: 0o600 });
  }

  if (originalContent !== null) {
    const flags = fsConstants.O_RDWR | (fsConstants.O_NOFOLLOW || 0);
    const handle = await fs.open(realTarget, flags);
    try {
      await handle.truncate(0);
      await handle.writeFile(patchedContent, 'utf8');
    } finally {
      await handle.close();
    }
  } else {
    await fs.writeFile(realTarget, patchedContent, { encoding: 'utf8', flag: 'wx' });
  }
  logger.info('REMEDIATION', `Applied auto-remediation patch to ${targetPath} (backup: ${backupPath || 'none'})`);

  return { filePath: targetPath, applied: true, backupPath };
}

/**
 * Validate a branch name against git check-ref-format rules (plus the
 * leading-dash case that breaks `git checkout -b <name>`).
 */
export function isValidBranchName(name) {
  if (typeof name !== 'string' || name === '' || name === '@') return false;
  if (name.startsWith('-') || name.startsWith('/') || name.endsWith('/') || name.endsWith('.')) return false;
  if (name.includes('..') || name.includes('@{') || name.includes('//')) return false;
  if (/[\u0000-\u0020\u007f~^:?*[\\]/.test(name)) return false;
  return name.split('/').every(part => part !== '' && !part.startsWith('.') && !part.endsWith('.lock'));
}

/**
 * Generate a shell script to create a Git branch, commit fixes, and push / open PR.
 * The commit message claims only what the caller says was done:
 * pass `options.descriptions` (patch descriptions) or
 * `options.commitMessage`; the default names the files, nothing more.
 * @param {Array<string>} filesModified Non-empty list of staged files
 * @param {string} [branchName]
 * @param {Object} [options] { descriptions?: string[], commitMessage?: string }
 * @returns {string} Shell script
 */
export function generateRemediationPrScript(filesModified = [], branchName = '', options = {}) {
  if (!Array.isArray(filesModified) || filesModified.length === 0
    || filesModified.some(f => typeof f !== 'string' || f.trim() === '')) {
    throw new Error('generateRemediationPrScript requires a non-empty list of modified files');
  }
  const branch = branchName || `security-hardening-${Date.now().toString(36)}`;
  if (!isValidBranchName(branch)) {
    throw new Error(`Invalid branch name '${branch}': must satisfy git check-ref-format and not start with '-'`);
  }
  // Every interpolated value is escaped for its double-quoted context:
  // an unescaped $(...) or backtick would run even inside double quotes.
  const filesList = filesModified.map(f => `"${shDoubleQuoteEscape(f)}"`).join(' ');

  let commitMessage;
  if (typeof options.commitMessage === 'string' && options.commitMessage.trim() !== '') {
    commitMessage = options.commitMessage;
  } else {
    const descriptions = Array.isArray(options.descriptions)
      ? options.descriptions.filter(d => typeof d === 'string' && d.trim() !== '')
      : [];
    const body = descriptions.length > 0
      ? descriptions.map(d => `- ${d.replace(/\s*\n\s*/g, ' ').trim()}`).join('\n')
      : filesModified.map(f => `- ${f.replace(/[\u0000-\u001f\u007f]/g, '?')}`).join('\n');
    commitMessage = `security(vigilante): apply auto-remediation patches\n\n${body}\n\nGenerated by Vigilante Self-Healing Auto-Remediator.`;
  }

  return `#!/usr/bin/env bash
set -euo pipefail

BRANCH_NAME="${shDoubleQuoteEscape(branch)}"
echo "🌿 Creating security hardening branch: \${BRANCH_NAME}"
git checkout -b "\${BRANCH_NAME}"

echo "📦 Staging auto-remediated files..."
git add -- ${filesList}

echo "✍️ Committing security fixes..."
git commit -m "${shDoubleQuoteEscape(commitMessage)}"

echo "🚀 Ready to push:"
echo "git push -u origin \${BRANCH_NAME}"
`;
}
