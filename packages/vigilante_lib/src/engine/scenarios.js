import fs from 'fs/promises';
import fsSync from 'fs';
import path from 'path';
import * as yaml from 'js-yaml';
import { execFileSync } from 'child_process';

/**
 * Scenario Engine
 * Loads and runs security scenario playbooks (YAML format).
 */

import { fileURLToPath } from 'url';
import { resolvePathInside, assertDnsLabel, getVigilanteScenariosDir } from './config.js';

/**
 * Split a scenario step command into argv words using shell quoting rules
 * (whitespace separation, single quotes literal, double quotes with \"
 * and \\ escapes, backslash escaping). The result is executed WITHOUT a
 * shell, so metacharacters in the command (`;`, `&&`, `$()`, backticks,
 * redirects) become inert literal arguments instead of host commands.
 * Quoting still works for the intended use: everything after a `--` in a
 * kubectl step (e.g. `sh -c '...'`) is passed through as pod argv exactly
 * as written.
 */
export function splitCommandWords(command) {
  const words = [];
  let current = '';
  let hasWord = false;
  let quote = null; // null | "'" | '"'
  const s = String(command);
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (quote === "'") {
      if (ch === "'") quote = null;
      else current += ch;
    } else if (quote === '"') {
      if (ch === '"') quote = null;
      else if (ch === '\\' && (s[i + 1] === '"' || s[i + 1] === '\\')) current += s[++i];
      else current += ch;
    } else if (ch === "'" || ch === '"') {
      quote = ch;
      hasWord = true;
    } else if (ch === '\\' && i + 1 < s.length) {
      current += s[++i];
      hasWord = true;
    } else if (/\s/.test(ch)) {
      if (hasWord || current.length > 0) {
        words.push(current);
        current = '';
        hasWord = false;
      }
    } else {
      current += ch;
      hasWord = true;
    }
  }
  if (quote !== null) {
    throw new Error(`Unterminated ${quote} quote in scenario command`);
  }
  if (hasWord || current.length > 0) words.push(current);
  return words;
}


const MAX_SCENARIO_BYTES = 1024 * 1024;
const KUBECTL_VERBS = new Set(['get', 'describe', 'run', 'exec', 'apply', 'create', 'delete', 'label', 'annotate', 'wait', 'logs', 'patch', 'scale', 'rollout', 'expose', 'cp']);
const HELM_VERBS = new Set(['install', 'upgrade', 'uninstall', 'template', 'list', 'status', 'lint', 'package']);
const FORBIDDEN_KUBECTL_FLAGS = ['--kubeconfig', '--context', '--server', '--as', '--as-group', '--token', '--certificate-authority', '--client-certificate', '--client-key', '--user', '--cluster', '--namespace', '-n'];
const FORBIDDEN_HELM_FLAGS = ['--kubeconfig', '--kube-context', '--kube-apiserver', '--kube-token', '--kube-ca-file', '--kube-as-user', '--kube-as-group', '--post-renderer', '--namespace', '-n'];

function redactCommandArgs(args) {
  return args.map((a) => (/password|passwd|token|secret|api[-_]?key/i.test(a) && a.includes('='))
    ? a.replace(/=.*/, '=[REDACTED]') : a);
}

function assertCommandAllowed(tool, args) {
  const dashdash = args.indexOf('--');
  const head = dashdash === -1 ? args : args.slice(0, dashdash);
  const verbs = tool === 'kubectl' ? KUBECTL_VERBS : HELM_VERBS;
  const forbidden = tool === 'kubectl' ? FORBIDDEN_KUBECTL_FLAGS : FORBIDDEN_HELM_FLAGS;
  const verb = head.find((a) => !a.startsWith('-'));
  if (!verb || !verbs.has(verb)) {
    throw new Error(`Scenario ${tool} verb '${verb || '(none)'}' is not in the allowlist (${[...verbs].join(', ')})`);
  }
  for (const arg of head) {
    const flag = arg.split('=')[0];
    if (forbidden.includes(flag)) {
      throw new Error(`Scenario ${tool} flag '${flag}' is forbidden (cluster/identity/namespace are set by the engine, not the playbook)`);
    }
  }
}

async function readScenarioFileContained(dir, filePath) {
  const stat = await fs.stat(filePath);
  if (stat.size > MAX_SCENARIO_BYTES) {
    throw new Error(`Scenario file exceeds ${MAX_SCENARIO_BYTES}-byte cap: ${filePath}`);
  }
  const realDir = fsSync.realpathSync(dir);
  const realFile = fsSync.realpathSync(filePath);
  if (realFile !== realDir && !realFile.startsWith(realDir + path.sep)) {
    throw new Error(`Scenario file escapes scenario directory: ${filePath}`);
  }
  return fs.readFile(realFile, 'utf8');
}

export class ScenarioEngine {
  constructor(options = {}) {
    this.userScenarioDir = options.scenarioDir || getVigilanteScenariosDir();
    const currentDir = path.dirname(fileURLToPath(import.meta.url));
    this.bundledScenarioDir = path.join(currentDir, '..', '..', 'scenarios');
  }

  async listScenarios() {
    const scenarios = [];
    
    for (const dir of [this.bundledScenarioDir, this.userScenarioDir]) {
      let files;
      try {
        files = await fs.readdir(dir);
      } catch (err) {
        if (err.code !== 'ENOENT') console.error(`Error reading scenarios from ${dir}:`, err);
        continue;
      }
      for (const file of files) {
        if (!file.endsWith('.yaml') && !file.endsWith('.yml')) continue;
        try {
          const content = await readScenarioFileContained(dir, path.join(dir, file));
          const parsed = yaml.load(content);
          if (parsed && parsed.name) {
            scenarios.push({
              id: path.basename(file, path.extname(file)),
              name: parsed.name,
              description: parsed.description,
            });
          }
        } catch (err) {
          // One bad/escaping scenario must not drop the rest (B-26).
          console.error(`Skipping scenario ${file} in ${dir}: ${err.message}`);
        }
      }
    }
    
    // Deduplicate by ID
    const uniqueScenarios = Array.from(new Map(scenarios.map(s => [s.id, s])).values());
    return uniqueScenarios;
  }

  async runScenario(scenarioId) {
    // The scenario id must resolve inside the scenario directories — a
    // '../' id would otherwise load (and execute the steps of) any YAML
    // file on disk.
    const filePaths = [];
    for (const dir of [this.userScenarioDir, this.bundledScenarioDir]) {
      for (const ext of ['yaml', 'yml']) {
        try {
          filePaths.push(resolvePathInside(dir, `${scenarioId}.${ext}`));
        } catch {
          // Id escapes this directory: not a candidate.
        }
      }
    }

    let content = null;
    let lastErr = null;
    const dirs = [this.userScenarioDir, this.bundledScenarioDir];
    for (let i = 0; i < filePaths.length && !content; i++) {
      try {
        content = await readScenarioFileContained(dirs[Math.floor(i / 2)], filePaths[i]);
      } catch (e) {
        lastErr = e;
      }
    }

    if (!content) {
      throw new Error(`Scenario ${scenarioId} not found.${lastErr && lastErr.code !== 'ENOENT' ? ` (${lastErr.message})` : ''}`);
    }

    let playbook;
    try {
      playbook = yaml.load(content);
    } catch (err) {
      throw new Error(`Scenario ${scenarioId} is malformed YAML: ${err.message}`);
    }
    if (!playbook || typeof playbook !== 'object' || typeof playbook.name !== 'string' || !playbook.name) {
      throw new Error(`Scenario ${scenarioId} is malformed: missing name`);
    }
    if (!Array.isArray(playbook.steps) || playbook.steps.length === 0) {
      throw new Error(`Scenario ${playbook.name} has no steps; refusing to report completion`);
    }
    console.log(`[+] Starting scenario: ${playbook.name}`);
    console.log(`[i] Description: ${playbook.description ?? ''}\n`);

    let stepsRun = 0;
    for (const step of playbook.steps) {
      if (!step || typeof step !== 'object' || typeof step.type !== 'string') {
        throw new Error(`Scenario ${playbook.name} has a malformed step (missing type)`);
      }
      console.log(`[*] Executing step: ${step.name || step.type}`);
      if (step.type === 'kubectl') {
        if (typeof step.command !== 'string' || !step.command.trim()) {
          throw new Error(`Step '${step.name || 'kubectl'}' is missing a command`);
        }
        this.executeKubectl(step.command, step.namespace);
      } else if (step.type === 'helm') {
        if (typeof step.command !== 'string' || !step.command.trim()) {
          throw new Error(`Step '${step.name || 'helm'}' is missing a command`);
        }
        this.executeHelm(step.command, step.namespace);
      } else if (step.type === 'delay') {
        const seconds = Number(step.seconds);
        if (!Number.isFinite(seconds) || seconds < 0 || seconds > 3600) {
          throw new Error(`Step '${step.name || 'delay'}' has invalid delay seconds: ${step.seconds}`);
        }
        console.log(`    ...waiting ${seconds} seconds...`);
        await new Promise(r => setTimeout(r, seconds * 1000));
      } else {
        throw new Error(`Unknown step type: ${step.type}`);
      }
      stepsRun++;
    }

    console.log(`\n[+] Scenario ${playbook.name} completed.`);
    return { name: playbook.name, stepsRun, completed: true };
  }

  executeKubectl(command, namespace = 'default') {
    assertDnsLabel(namespace, 'namespace');
    const words = splitCommandWords(command);
    assertCommandAllowed('kubectl', words);
    // B-25: -n must precede any '--' or it lands in pod argv.
    const dashdash = words.indexOf('--');
    const args = dashdash === -1
      ? [...words, '-n', namespace]
      : [...words.slice(0, dashdash), '-n', namespace, ...words.slice(dashdash)];
    console.log(`    > kubectl ${redactCommandArgs(args).join(' ')}`);
    execFileSync('kubectl', args, { stdio: 'inherit', timeout: 120000 });
  }

  executeHelm(command, namespace = 'default') {
    assertDnsLabel(namespace, 'namespace');
    const words = splitCommandWords(command);
    assertCommandAllowed('helm', words);
    const verb = words.find((a) => !a.startsWith('-'));
    const args = ['install', 'upgrade', 'uninstall', 'status', 'list', 'template'].includes(verb)
      ? [...words, '-n', namespace] : words;
    console.log(`    > helm ${redactCommandArgs(args).join(' ')}`);
    execFileSync('helm', args, { stdio: 'inherit', timeout: 300000 });
  }
}
