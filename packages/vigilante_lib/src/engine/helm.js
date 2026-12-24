import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import { getVigilanteValuesDir, getInstanceValuesDir, sanitizePathComponent } from './config.js';

// A-9: substituted values land raw in YAML text helm consumes. A value
// carrying a newline + indentation injects arbitrary values keys, and
// '$&'-style replacement patterns re-insert the placeholder. Validate each
// value against the charset its kind actually allows (fail closed) and
// substitute via a replacer function so '$' sequences stay literal.
const DNS_LABEL = /^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/;
const DNS_HOSTNAME = /^[a-zA-Z0-9]([-a-zA-Z0-9]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([-a-zA-Z0-9]*[a-zA-Z0-9])?)*$/;
const DNS_SUBDOMAIN = /^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$/;
// Cluster names are operator-chosen identifiers (k3d/k3s names), not YAML
// structure: word chars, dot, dash, underscore only.
const CLUSTER_NAME = /^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$/;

function assertSubstitutionValue(field, value, pattern, kind, maxLength) {
  if (typeof value !== 'string' || value.length > maxLength || !pattern.test(value)) {
    throw new Error(
      `Invalid ${field} for Helm values substitution: ${JSON.stringify(value)} is not a valid ${kind}; ` +
      'refusing to render values with an unvalidated substitution (YAML injection guard)'
    );
  }
  return value;
}

/**
 * Replace template placeholders in values content
 * @param {string} content
 * @param {Object} context
 * @returns {string}
 */
export function renderTemplate(content, context = {}) {
  const placeholders = {
    '{{DOMAIN}}': assertSubstitutionValue('domain', context.domain || 'vigilante.local', DNS_HOSTNAME, 'DNS hostname', 253),
    '{{TLS_SECRET}}': assertSubstitutionValue('tlsSecretName', context.tlsSecretName || 'vigil-soc-tls', DNS_SUBDOMAIN, 'Kubernetes secret name (DNS subdomain)', 253),
    '{{NAMESPACE}}': assertSubstitutionValue('namespace', context.namespace || 'default', DNS_LABEL, 'Kubernetes namespace (DNS label)', 63),
    '{{CLUSTER_NAME}}': assertSubstitutionValue('clusterName', context.clusterName || 'vigilante-dev', CLUSTER_NAME, 'cluster name', 253)
  };

  let rendered = content;
  for (const [key, val] of Object.entries(placeholders)) {
    rendered = rendered.replaceAll(key, () => val);
  }

  return rendered;
}

/**
 * Resolve Helm values arguments (-f default -f custom) for a chart.
 *
 * A-8 hardening:
 * - namespace/moduleId/chartName are sanitized before becoming path
 *   components of candidate override paths, so a '../' in any of them
 *   cannot read an arbitrary YAML file outside the values trees.
 * - A defaultValuesPath that cannot be read/rendered THROWS (fail closed)
 *   instead of warning and installing with chart defaults. Likewise an
 *   existing custom override that cannot be read/rendered throws instead
 *   of being silently skipped. Only a genuinely absent candidate is
 *   skipped.
 * - Rendered files (which may carry user secrets from custom values) are
 *   written 0600 into a private mkdtemp dir. The returned args array
 *   carries a cleanup handle — `await args.cleanup()` removes the temp
 *   dir, `args.tempDir` / `args.renderedFiles` name what it holds — so
 *   callers can unlink after helm runs. Callers that spread the array
 *   (`...valuesArgs`) keep the reference and can still call cleanup.
 *   Self-cleanup options: `cleanupOnExit: true` removes the dir on
 *   process exit; `cleanupAfterMs: <ms>` schedules an unref'd timer.
 *   Neither is on by default: helm installs can run for many minutes and
 *   deleting values mid-install would break them, so the caller that
 *   knows when helm finished owns the unlink.
 *
 * @param {Object} params
 * @param {string} params.moduleId - e.g. 'vigil-soc'
 * @param {string} params.chartName - e.g. 'opensearch' or 'opensearch-dashboards'
 * @param {string} params.defaultValuesPath - Path to module's default values.yaml
 * @param {string} [params.customValuesPath] - Explicit CLI values file
 * @param {string} [params.customValuesDir] - Explicit CLI values directory
 * @param {string} [params.domain='vigilante.local']
 * @param {string} [params.tlsSecretName='vigil-soc-tls']
 * @param {string} [params.namespace='default']
 * @param {string} [params.clusterName='vigilante-dev']
 * @param {Function} [params.onLog] - Optional logger
 * @param {boolean} [params.cleanupOnExit=false] - Remove rendered values on process exit
 * @param {number} [params.cleanupAfterMs] - Remove rendered values after this many ms (unref'd)
 * @returns {Promise<string[]>} Helm CLI args array (e.g. ['-f', 'path1', '-f', 'path2'])
 *   with .cleanup(), .tempDir and .renderedFiles attached.
 */
export async function resolveChartValuesArgs({
  moduleId,
  chartName,
  defaultValuesPath,
  customValuesPath,
  customValuesDir,
  domain = 'vigilante.local',
  tlsSecretName = 'vigil-soc-tls',
  namespace = 'default',
  clusterName = 'vigilante-dev',
  onLog = null,
  cleanupOnExit = false,
  cleanupAfterMs = null
}) {
  const args = [];
  const cwd = process.cwd();

  // Sanitized single path components for every candidate path below.
  const safeNamespace = namespace ? sanitizePathComponent(namespace) : namespace;
  const safeModuleId = sanitizePathComponent(moduleId);
  const safeChartName = sanitizePathComponent(chartName);
  const hasNamespace = Boolean(namespace && namespace !== 'default');

  // Rendered values go to a private per-call temp directory with sanitized
  // filenames: moduleId/chartName are data, and embedding them raw in a
  // fixed shared-/tmp filename allowed '../' escapes, collisions between
  // concurrent runs, and pre-planted symlink following.
  let tempDir = null;
  const renderedFiles = [];
  const getTempDir = async () => {
    if (!tempDir) {
      tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-helm-values-'));
    }
    return tempDir;
  };
  const renderedName = (suffix) => `${safeModuleId}-${safeChartName}-${suffix}`;
  const writeRendered = async (suffix, content) => {
    const renderedFilePath = path.join(await getTempDir(), renderedName(suffix));
    await fs.writeFile(renderedFilePath, content, { encoding: 'utf8', mode: 0o600 });
    renderedFiles.push(renderedFilePath);
    return renderedFilePath;
  };
  let cleanedUp = false;
  const cleanup = async () => {
    if (cleanedUp || !tempDir) return;
    cleanedUp = true;
    await fs.rm(tempDir, { recursive: true, force: true });
  };

  try {
    // 1. Render default values template. Fail closed: a caller that named
    // a default values file expects those defaults applied; proceeding
    // without them silently installs chart defaults instead.
    if (defaultValuesPath) {
      let renderedContent;
      try {
        const rawContent = await fs.readFile(defaultValuesPath, 'utf8');
        renderedContent = renderTemplate(rawContent, {
          domain,
          tlsSecretName,
          namespace,
          clusterName
        });
      } catch (err) {
        throw new Error(`Could not read/render default Helm values at ${defaultValuesPath}: ${err.message} (refusing to install without module defaults)`);
      }
      args.push('-f', await writeRendered('rendered.yaml', renderedContent));
    }

    // 2. Discover user custom override files. Every namespace/module/chart
    // component is sanitized, so candidates stay inside their base tree.
    const candidatePaths = [];
    const addCandidates = (baseDir) => {
      if (hasNamespace) {
        candidatePaths.push(path.resolve(baseDir, safeNamespace, safeModuleId, `${safeChartName}.yaml`));
        candidatePaths.push(path.resolve(baseDir, safeNamespace, safeModuleId, `${safeChartName}.yml`));
        candidatePaths.push(path.resolve(baseDir, safeNamespace, `${safeChartName}.yaml`));
        candidatePaths.push(path.resolve(baseDir, safeNamespace, `${safeChartName}.yml`));
      }
      candidatePaths.push(path.resolve(baseDir, safeModuleId, `${safeChartName}.yaml`));
      candidatePaths.push(path.resolve(baseDir, safeModuleId, `${safeChartName}.yml`));
      candidatePaths.push(path.resolve(baseDir, `${safeChartName}.yaml`));
      candidatePaths.push(path.resolve(baseDir, `${safeChartName}.yml`));
    };

    // A. Explicit CLI file passed (operator-named path, used as given)
    if (customValuesPath) {
      candidatePaths.push(path.resolve(cwd, customValuesPath));
    }

    // B. Instance values dir: $XDG_CONFIG_HOME/.vigilante/instances/<clusterName>/values/<namespace>/<module>/<chart>.yaml
    // (getInstanceValuesDir sanitizes clusterName into a single component.)
    if (clusterName) {
      addCandidates(getInstanceValuesDir(clusterName));
    }

    // C. Explicit CLI directory passed
    if (customValuesDir) {
      addCandidates(path.resolve(cwd, customValuesDir));
    }

    // D. Workspace ./values/<namespace>/<module>/<chart>.yaml or ./values/<module>/<chart>.yaml
    addCandidates(path.resolve(cwd, 'values'));

    // E. Workspace ./config/values/<namespace>/<module>/<chart>.yaml
    addCandidates(path.resolve(cwd, 'config', 'values'));

    // F. XDG User Directory: $XDG_CONFIG_HOME/vigilante/values/<namespace>/<module>/<chart>.yaml
    addCandidates(getVigilanteValuesDir());

    // Find first existing user custom file. Absent candidates are skipped;
    // an existing candidate that cannot be read/rendered fails closed
    // rather than silently falling through to another file or none.
    for (const candidate of candidatePaths) {
      try {
        await fs.access(candidate);
      } catch (err) {
        if (err.code === 'ENOENT' || err.code === 'ENOTDIR') continue;
        throw new Error(`Could not access custom Helm values candidate ${candidate}: ${err.message}`);
      }
      if (onLog) onLog(`[helm] Applying custom values override: ${path.relative(cwd, candidate)}`);

      // Always render user custom file as well to resolve any {{DOMAIN}}, {{TLS_SECRET}}, etc.
      let renderedUserContent;
      try {
        const rawUserContent = await fs.readFile(candidate, 'utf8');
        renderedUserContent = renderTemplate(rawUserContent, {
          domain,
          tlsSecretName,
          namespace,
          clusterName
        });
      } catch (err) {
        throw new Error(`Could not read/render custom Helm values override ${candidate}: ${err.message} (refusing to silently skip an existing override)`);
      }

      args.push('-f', await writeRendered('user-rendered.yaml', renderedUserContent));
      break;
    }
  } catch (err) {
    await cleanup().catch(() => {});
    throw err;
  }

  // Cleanup handle + optional self-cleanup. Attached as properties so the
  // array stays spreadable into helm argv exactly as before.
  args.cleanup = cleanup;
  args.tempDir = tempDir;
  args.renderedFiles = renderedFiles;
  if (tempDir && cleanupOnExit) {
    process.once('exit', () => {
      try { fsSync.rmSync(tempDir, { recursive: true, force: true }); } catch { /* best effort */ }
    });
  }
  if (tempDir && Number.isFinite(cleanupAfterMs) && cleanupAfterMs > 0) {
    setTimeout(() => { cleanup().catch(() => {}); }, cleanupAfterMs).unref();
  }

  return args;
}

/**
 * Export default starter values files into target directory
 * @param {Object} options
 * @param {string} [options.moduleId] - Optional specific module to export
 * @param {string} [options.targetDir='./values'] - Destination directory
 * @param {boolean} [options.useXdg=false] - Export into the XDG values directory instead of targetDir
 * @param {string} [options.domain='vigilante.local']
 * @param {string} [options.clusterName='vigilante-dev']
 * @param {Function} [options.onLog]
 * @returns {Promise<Array<{ moduleId: string, chartName: string, destPath: string }>>}
 */
export async function exportStarterValues({
  moduleId = null,
  targetDir = './values',
  useXdg = false,
  domain = 'vigilante.local',
  clusterName = 'vigilante-dev',
  onLog = null
} = {}) {
  const cwd = process.cwd();
  const destBase = (useXdg || targetDir === 'xdg')
    ? getVigilanteValuesDir()
    : path.resolve(cwd, targetDir);
  const exported = [];

  // Discover modules with values templates
  const modulesDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../modules');
  const availableModules = await getAvailableModuleIds(modulesDir);

  const targetModules = moduleId ? [moduleId] : availableModules;

  for (const mod of targetModules) {
    // moduleId may come from the caller; never let it escape either tree.
    const safeMod = sanitizePathComponent(mod);
    const modValuesDir = path.join(modulesDir, safeMod, 'values');
    try {
      const files = await fs.readdir(modValuesDir);
      const yamlFiles = files.filter(f => f.endsWith('.yaml') || f.endsWith('.yml'));

      for (const file of yamlFiles) {
        const srcPath = path.join(modValuesDir, file);
        const modDestDir = path.join(destBase, safeMod);
        await fs.mkdir(modDestDir, { recursive: true });
        const destPath = path.join(modDestDir, file);

        const rawContent = await fs.readFile(srcPath, 'utf8');
        const rendered = renderTemplate(rawContent, {
          domain,
          tlsSecretName: `${safeMod}-tls`,
          namespace: safeMod,
          clusterName
        });

        await fs.writeFile(destPath, rendered, 'utf8');
        const chartName = file.replace(/\.(yaml|yml)$/, '');
        exported.push({ moduleId: mod, chartName, destPath });

        if (onLog) onLog(`✔ Exported starter values: ${path.relative(cwd, destPath)}`);
      }
    } catch (err) {
      // A module the caller named explicitly must fail closed; in
      // discover-all mode a module without values is just skipped.
      if (moduleId) throw err;
      if (onLog) onLog(`[helm] Note: No default values found for module '${mod}' (${err.message})`);
    }
  }

  return exported;
}

/**
 * Helper to discover modules that have a values directory
 */
async function getAvailableModuleIds(modulesDir) {
  const modIds = [];
  try {
    const entries = await fs.readdir(modulesDir, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.isDirectory()) {
        try {
          await fs.access(path.join(modulesDir, entry.name, 'values'));
          modIds.push(entry.name);
        } catch {
          // No values dir
        }
      }
    }
  } catch {
    // Ignore
  }
  return modIds.length > 0 ? modIds : ['opensearch', 'vigil-soc', 'kctf', 'openvas', 'wazuh', 'flamingo', 'falco', 'suricata', 'zeek', 'zap', 'bloodhound'];
}

/**
 * List all configurable chart values across modules and check for active user overrides
 * @param {Object} options
 * @param {string} [options.customValuesDir]
 * @returns {Promise<Array<{ moduleId: string, chartName: string, defaultPath: string, userOverridePath: string|null, xdgPath: string }>>}
 */
export async function listChartValues({ customValuesDir } = {}) {
  const cwd = process.cwd();
  const modulesDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../modules');
  const results = [];

  const availableModules = await getAvailableModuleIds(modulesDir);

  for (const mod of availableModules) {
    const modValuesDir = path.join(modulesDir, mod, 'values');
    try {
      const files = await fs.readdir(modValuesDir);
      const yamlFiles = files.filter(f => f.endsWith('.yaml') || f.endsWith('.yml'));

      for (const file of yamlFiles) {
        const chartName = file.replace(/\.(yaml|yml)$/, '');
        const defaultPath = path.join(modValuesDir, file);

        // Check if user override exists
        let userOverridePath = null;
        const xdgValuesDir = getVigilanteValuesDir();
        const candidates = [
          path.resolve(cwd, 'values', mod, file),
          path.resolve(cwd, 'values', file),
          path.resolve(cwd, 'config', 'values', mod, file),
          path.resolve(cwd, 'config', 'values', file),
          path.resolve(xdgValuesDir, mod, file),
          path.resolve(xdgValuesDir, file)
        ];

        if (customValuesDir) {
          candidates.unshift(path.resolve(cwd, customValuesDir, mod, file));
          candidates.unshift(path.resolve(cwd, customValuesDir, file));
        }

        for (const cand of candidates) {
          try {
            await fs.access(cand);
            userOverridePath = cand.startsWith(cwd) ? path.relative(cwd, cand) : cand;
            break;
          } catch {
            // Not found
          }
        }

        results.push({
          moduleId: mod,
          chartName,
          defaultPath: path.relative(cwd, defaultPath),
          xdgPath: path.resolve(xdgValuesDir, mod, file),
          userOverridePath
        });
      }
    } catch {
      // Ignore
    }
  }

  return results;
}
