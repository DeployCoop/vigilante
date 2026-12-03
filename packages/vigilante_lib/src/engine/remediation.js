/**
 * Self-Healing Auto-Remediator ("Auto-Patch & Pull Request Engine")
 * Analyzes findings from Shift-Left Audit (VIGIL-K8S-*, VIGIL-DOCKER-*) and KSPM (PSS).
 * Automatically generates unified code diffs, applies patches, and prepares Git PR scripts.
 */

import fs from 'node:fs/promises';
import path from 'node:path';
import { load as yamlLoad, dump as yamlDump } from 'js-yaml';
import { logger } from '../utils/logger.js';
import { shDoubleQuoteEscape, resolvePathInside } from './config.js';

/**
 * Generate a patch for a specific finding in Kubernetes or Dockerfile content
 * @param {Object} finding e.g. { ruleId: 'VIGIL-K8S-004', message: '...' }
 * @param {string} fileContent Raw content of file
 * @param {string} [fileType='yaml'] 'yaml' or 'dockerfile'
 * @returns {Object} { patchedContent, modified: boolean, diffSnippet: string, description: string }
 */
export function generatePatchForFinding(finding, fileContent, fileType = 'yaml') {
  const ruleId = finding.ruleId || finding.id || '';
  let patchedContent = fileContent;
  let modified = false;
  let description = '';

  if (fileType === 'yaml' || fileType === 'k8s') {
    try {
      const doc = yamlLoad(fileContent);
      if (doc && (doc.kind === 'Pod' || doc.kind === 'Deployment' || doc.kind === 'StatefulSet' || doc.kind === 'DaemonSet')) {
        const podSpec = doc.kind === 'Pod' ? doc.spec : doc.spec?.template?.spec;

        if (podSpec && Array.isArray(podSpec.containers)) {
          for (const container of podSpec.containers) {
            // Fix 1: Missing resource limits (VIGIL-K8S-004)
            if (ruleId === 'VIGIL-K8S-004' || !container.resources || !container.resources.limits) {
              container.resources = container.resources || {};
              container.resources.limits = container.resources.limits || { cpu: '500m', memory: '512Mi' };
              container.resources.requests = container.resources.requests || { cpu: '100m', memory: '128Mi' };
              modified = true;
              description += 'Injected standard CPU and memory requests/limits. ';
            }

            // Fix 2: Privileged container or PSS violation (VIGIL-K8S-001)
            if (ruleId === 'VIGIL-K8S-001' || ruleId.includes('PRIVILEGED') || !container.securityContext) {
              container.securityContext = container.securityContext || {};
              container.securityContext.privileged = false;
              container.securityContext.allowPrivilegeEscalation = false;
              container.securityContext.readOnlyRootFilesystem = true;
              container.securityContext.runAsNonRoot = true;
              container.securityContext.runAsUser = container.securityContext.runAsUser || 10001;
              container.securityContext.capabilities = container.securityContext.capabilities || {};
              container.securityContext.capabilities.drop = ['ALL'];
              modified = true;
              description += 'Hardened container securityContext (readOnlyRoot, drop ALL capabilities, non-root). ';
            }

            // Fix 3: Image with latest or unpinned tag (VIGIL-K8S-003)
            // A digest cannot be computed here: this function is
            // synchronous with no registry access, and the previous code
            // pinned EVERY image to one hardcoded digest
            // (1.27.1@sha256:7b1e4c7a…), which is wrong for every image
            // but one. Report the unpinned image as an operator action
            // instead of fabricating a pin; `modified` stays false
            // when this is the only thing that fired.
            if (ruleId === 'VIGIL-K8S-003' || (container.image && container.image.endsWith(':latest'))) {
              if (container.image) {
                description += `Image '${container.image}' uses the mutable :latest tag: resolve its digest (docker buildx imagetools inspect ${container.image}) and pin it manually — no digest was fabricated. `;
              }
            }
          }

          if (modified) {
            patchedContent = yamlDump(doc);
          }
        }
      }
    } catch (err) {
      logger.warn('REMEDIATION', `YAML parse failed for remediation: ${err.message}`);
    }
  } else if (fileType === 'dockerfile') {
    // Dockerfile remediation rules
    let lines = fileContent.split('\n');

    // Rule 1: Dockerfile running as root (VIGIL-DOCKER-003)
    if (ruleId === 'VIGIL-DOCKER-003' || !fileContent.includes('USER ')) {
      // Insert USER 10001 before ENTRYPOINT or CMD
      let insertIdx = lines.findIndex(l => l.trim().startsWith('ENTRYPOINT') || l.trim().startsWith('CMD'));
      if (insertIdx === -1) insertIdx = lines.length;
      lines.splice(insertIdx, 0, '# Added by Vigilante Auto-Remediator', 'USER 10001:10001');
      modified = true;
      description += 'Injected non-root USER 10001:10001. ';
    }

    // Rule 2: Unpinned base image (VIGIL-DOCKER-001)
    // Same as k8s Fix 3: no registry access here, so no digest can be
    // computed. The old code rewrote every FROM x:latest to
    // x:alpine3.19@sha256:c5b1261d… — an alpine digest on a non-alpine
    // image. Report as an operator action; leave the line untouched.
    if (ruleId === 'VIGIL-DOCKER-001' || lines.some(l => l.trim().startsWith('FROM') && l.includes(':latest'))) {
      for (const line of lines) {
        if (line.trim().startsWith('FROM') && line.includes(':latest')) {
          description += `Base image '${line.trim()}' uses the mutable :latest tag: resolve its digest (docker buildx imagetools inspect) and pin it manually — no digest was fabricated. `;
        }
      }
    }

    if (modified) {
      patchedContent = lines.join('\n');
    }
  }

  return {
    patchedContent,
    modified,
    description: description.trim() || 'No modifications required'
  };
}

/**
 * Generate a simple unified diff between original and patched strings
 * @param {string} original 
 * @param {string} patched 
 * @param {string} [fileName='manifest.yaml']
 * @returns {string} Diff string
 */
export function generateUnifiedDiff(original, patched, fileName = 'manifest.yaml') {
  if (original === patched) return '';
  const origLines = original.split('\n');
  const patchLines = patched.split('\n');

  const diff = [];
  diff.push(`--- a/${fileName}`);
  diff.push(`+++ b/${fileName}`);
  diff.push(`@@ -1,${origLines.length} +1,${patchLines.length} @@`);

  for (const line of patchLines) {
    if (!origLines.includes(line)) {
      diff.push(`+ ${line}`);
    } else {
      diff.push(`  ${line}`);
    }
  }

  return diff.join('\n');
}

/**
 * Apply generated patches directly to file on disk
 * @param {string} filePath 
 * @param {string} patchedContent 
 * @param {Object} [options={}]
 * @returns {Promise<{ filePath: string, applied: boolean, backupPath?: string }>}
 */
export async function applyPatchToFile(filePath, patchedContent, options = {}) {
  // R56: the target used to be written verbatim, so a crafted finding
  // (or a CLI --apply target) could write anywhere on disk. Contain
  // the target inside options.baseDir (default: the working directory)
  // and derive the backup from the contained target. Callers auditing
  // files elsewhere must pass that directory as baseDir; an absolute
  // target outside baseDir now fails closed instead of writing.
  const baseDir = options.baseDir || process.cwd();
  const targetPath = resolvePathInside(baseDir, filePath);
  const makeBackup = options.backup !== false;
  let backupPath = null;

  if (makeBackup) {
    backupPath = `${targetPath}.vigil-bak-${Date.now()}`;
    await fs.copyFile(targetPath, backupPath);
  }

  await fs.writeFile(targetPath, patchedContent, 'utf8');
  logger.info('REMEDIATION', `Applied auto-remediation patch to ${targetPath} (backup: ${backupPath || 'none'})`);

  return {
    filePath: targetPath,
    applied: true,
    backupPath
  };
}

/**
 * Generate a shell script to create a Git branch, commit fixes, and push / open PR
 * @param {Array<string>} filesModified 
 * @param {string} [branchName] 
 * @returns {string} Shell script
 */
export function generateRemediationPrScript(filesModified = [], branchName = '') {
  const branch = branchName || `security-hardening-${Date.now().toString(36)}`;
  // The generated script is meant to be executed by an operator, so every
  // interpolated value is escaped for its double-quoted context: an
  // unescaped $(...) or backtick in a branch name or file path would run
  // as a command even inside double quotes.
  const filesList = filesModified.map(f => `"${shDoubleQuoteEscape(f)}"`).join(' ');

  return `#!/usr/bin/env bash
set -euo pipefail

BRANCH_NAME="${shDoubleQuoteEscape(branch)}"
echo "🌿 Creating security hardening branch: \${BRANCH_NAME}"
git checkout -b "\${BRANCH_NAME}"

echo "📦 Staging auto-remediated files..."
git add -- ${filesList}

echo "✍️ Committing security fixes..."
git commit -m "security(vigilante): auto-remediate container & manifest hardening

- Injected readOnlyRootFilesystem and non-root securityContext
- Set missing CPU and memory requests/limits
- Flagged mutable :latest image tags for manual digest pinning (no digest fabricated — resolve with docker buildx imagetools inspect)
- Enforced non-root USER in Dockerfiles

Autonomously generated by Vigilante Self-Healing Auto-Remediator."

echo "🚀 Ready to push:"
echo "git push -u origin \${BRANCH_NAME}"
`;
}
