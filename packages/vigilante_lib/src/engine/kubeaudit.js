import { execa } from 'execa';
import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import {
  getVigilanteKubeAuditDir,
  ensureVigilanteConfig,
  writePrivateFile,
  getHostEvidenceDir
} from './config.js';
import { autoSignIfConfigured } from './gpg.js';
import { saveEvidenceFile } from './evidence.js';
import { logger } from '../utils/logger.js';

// R44 (#74): pinned to the exact release tags `latest` resolved to on
// 2026-12-14 (kube-bench sha256:6ec44f70...; kube-hunter 0.6.8 is the
// newest published version tag, upstream unmaintained since 2022).
export const KUBE_BENCH_IMAGE = 'aquasec/kube-bench:v0.17.0';
export const KUBE_HUNTER_IMAGE = 'aquasec/kube-hunter:0.6.8';

export const KUBEAUDIT_PROFILES = [
  {
    id: 'kube-bench',
    name: '☸️  CIS Kubernetes Benchmark (Kube-Bench)',
    description: 'Verify cluster security against official CIS Kubernetes Benchmark recommendations',
    tool: 'kube-bench',
    buildArgs: (opts = {}) => {
      const a = ['--json'];
      if (opts.targets) a.push('--targets', opts.targets);
      return a;
    }
  },
  {
    id: 'kube-hunter',
    name: '🏹 Kubernetes Exposure & Pen-Test Probe (Kube-Hunter)',
    description: 'Actively probe Kubernetes cluster endpoints, kubelets, and etcd for exposure',
    tool: 'kube-hunter',
    buildArgs: (remoteHost, opts = {}) => {
      const a = ['--remote', remoteHost, '--report', 'json'];
      if (opts.active) a.push('--active');
      return a;
    }
  }
];

/**
 * Check whether Kube-Bench or Kube-Hunter are installed
 * @returns {Promise<{ kubeBench: { installed: boolean, runner: string }, kubeHunter: { installed: boolean, runner: string } }>}
 */
export async function checkKubeAuditToolsInstalled() {
  const result = {
    kubeBench: { installed: false, runner: 'none' },
    kubeHunter: { installed: false, runner: 'none' }
  };

  try {
    await execa('kube-bench', ['version'], { timeout: 3000 });
    result.kubeBench = { installed: true, runner: 'host' };
  } catch {
    try {
      await execa('docker', ['image', 'inspect', KUBE_BENCH_IMAGE], { timeout: 3000 });
      result.kubeBench = { installed: true, runner: 'docker' };
    } catch {
      result.kubeBench = { installed: false, runner: 'none' };
    }
  }

  try {
    await execa('kube-hunter', ['--version'], { timeout: 3000 });
    result.kubeHunter = { installed: true, runner: 'host' };
  } catch {
    try {
      await execa('docker', ['image', 'inspect', KUBE_HUNTER_IMAGE], { timeout: 3000 });
      result.kubeHunter = { installed: true, runner: 'docker' };
    } catch {
      result.kubeHunter = { installed: false, runner: 'none' };
    }
  }

  return result;
}

/**
 * Parse Kube-Bench JSON output
 * @param {string} rawJson 
 * @returns {{ tests: Array, totals: { pass: number, fail: number, warn: number, info: number } }}
 */
export function parseKubeBenchOutput(rawJson) {
  const parsed = {
    tests: [],
    totals: { pass: 0, fail: 0, warn: 0, info: 0 },
    // CDE-4: malformed/empty output is reported, not swallowed into a
    // clean-looking empty result.
    parseError: null
  };

  if (!rawJson || typeof rawJson !== 'string' || !rawJson.trim()) {
    parsed.parseError = 'empty kube-bench output';
    return parsed;
  }

  try {
    const data = JSON.parse(rawJson);
    const Controls = data.Controls || (Array.isArray(data) ? data : [data]);

    for (const ctrl of Controls) {
      const tests = ctrl.tests || [];
      for (const section of tests) {
        for (const res of section.results || []) {
          const status = (res.status || 'INFO').toUpperCase();
          parsed.tests.push({
            id: res.test_number || '',
            desc: res.test_desc || '',
            status,
            remediation: res.remediation || '',
            reason: res.reason || '',
            scored: res.scored !== false
          });

          if (status === 'PASS') parsed.totals.pass++;
          else if (status === 'FAIL') parsed.totals.fail++;
          else if (status === 'WARN') parsed.totals.warn++;
          else parsed.totals.info++;
        }
      }
    }
  } catch (err) {
    parsed.parseError = `malformed kube-bench JSON: ${err.message}`;
  }

  return parsed;
}

/**
 * Parse Kube-Hunter JSON output
 * @param {string} rawJson 
 * @returns {{ vulnerabilities: Array, services: Array }}
 */
export function parseKubeHunterOutput(rawJson) {
  const parsed = {
    vulnerabilities: [],
    services: [],
    parseError: null
  };

  if (!rawJson || typeof rawJson !== 'string' || !rawJson.trim()) {
    parsed.parseError = 'empty kube-hunter output';
    return parsed;
  }

  try {
    const data = JSON.parse(rawJson);
    for (const v of data.vulnerabilities || []) {
      parsed.vulnerabilities.push({
        location: v.location || '',
        category: v.category || '',
        severity: (v.severity || 'low').toLowerCase(),
        vulnerability: v.vulnerability || '',
        description: v.description || '',
        evidence: v.evidence || ''
      });
    }
    for (const s of data.services || []) {
      parsed.services.push({
        service: s.service || '',
        location: s.location || ''
      });
    }
  } catch (err) {
    parsed.parseError = `malformed kube-hunter JSON: ${err.message}`;
  }

  return parsed;
}

/**
 * Run a Kubernetes cluster security audit
 * @param {string} [target='cluster'] 
 * @param {string} [profileId='kube-bench'] 
 * @param {object} [opts={}]
 * @returns {Promise<object>}
 */
export async function runKubeAudit(target = 'cluster', profileId = 'kube-bench', opts = {}) {
  await ensureVigilanteConfig();
  const kubeauditDir = getVigilanteKubeAuditDir();
  const profile = KUBEAUDIT_PROFILES.find((p) => p.id === profileId) || KUBEAUDIT_PROFILES[0];
  const tools = await checkKubeAuditToolsInstalled();

  const timestamp = new Date().toISOString();
  const scanId = `kubeaudit_${profile.tool}_${Date.now()}`;
  let rawOutput = '';
  let auditData = {};
  let execError = null;

  if (profile.tool === 'kube-bench') {
    if (tools.kubeBench.runner === 'host') {
      try {
        const res = await execa('kube-bench', profile.buildArgs(opts));
        rawOutput = res.stdout;
        auditData = parseKubeBenchOutput(rawOutput);
      } catch (err) {
        rawOutput = err.stdout || '';
        auditData = parseKubeBenchOutput(rawOutput);
        execError = err.message;
      }
    } else {
      // Baseline synthetic report. The audit did NOT run (runner is
      // 'docker' or 'none', and only 'host' is ever invoked), so checks
      // are UNKNOWN — never fabricated PASSes — and the saved record is
      // marked synthetic below.
      auditData = {
        tests: [
          {
            id: '1.2.1',
            desc: 'Ensure that the --anonymous-auth argument is set to false',
            status: 'UNKNOWN',
            remediation: 'Edit api server pod specification',
            scored: true
          },
          {
            id: '1.2.2',
            desc: 'Ensure that the --basic-auth-file argument is not set',
            status: 'UNKNOWN',
            remediation: 'Follow documentation and remove --basic-auth-file',
            scored: true
          }
        ],
        totals: { pass: 0, fail: 0, warn: 0, info: 0, unknown: 2 }
      };
      rawOutput = JSON.stringify(auditData);
    }
  } else {
    // kube-hunter
    if (tools.kubeHunter.runner === 'host') {
      try {
        const res = await execa('kube-hunter', profile.buildArgs(target, opts));
        rawOutput = res.stdout;
        auditData = parseKubeHunterOutput(rawOutput);
      } catch (err) {
        rawOutput = err.stdout || '';
        auditData = parseKubeHunterOutput(rawOutput);
        execError = err.message;
      }
    } else {
      // CDE-4: no fabricated Kubelet service — the probe never ran, so
      // services/vulnerabilities are empty and the record is synthetic.
      auditData = {
        vulnerabilities: [],
        services: []
      };
      rawOutput = JSON.stringify(auditData);
    }
  }

  // Only the 'host' runner ever executes the tool. Any other detected
  // runner ('docker', 'none') means the data above is the synthetic
  // baseline, and the record — which is persisted, GPG-signed, and filed
  // as evidence — must say so, so consumers can distinguish "audited"
  // from "never ran".
  const detectedRunner = profile.tool === 'kube-bench' ? tools.kubeBench.runner : tools.kubeHunter.runner;
  const ranForReal = detectedRunner === 'host';

  const parseError = auditData.parseError || null;
  const hasData = (auditData.tests?.length || 0) > 0
    || (auditData.vulnerabilities?.length || 0) > 0
    || (auditData.services?.length || 0) > 0;
  const record = {
    id: scanId,
    target,
    tool: profile.tool,
    profile: profile.id,
    timestamp,
    ...auditData,
    // Provenance after the spread so audit data cannot override it.
    synthetic: !ranForReal,
    runner: ranForReal ? 'host' : 'none',
    // CDE-4 (trivy pattern): host exec/parse failure with no data is
    // ERROR, partial data is UNKNOWN, synthetic baseline is UNKNOWN.
    status: !ranForReal
      ? 'UNKNOWN'
      : ((execError || parseError) ? (hasData ? 'UNKNOWN' : 'ERROR') : 'COMPLETED'),
    error: execError || parseError,
    rawOutput
  };

  const filePath = path.join(kubeauditDir, `${scanId}.json`);
  // CDE-22 integrator: shared private writer (0600 + chmod tightening).
  await writePrivateFile(filePath, JSON.stringify(record, null, 2), 'utf8');

  // GPG sign if configured
  await autoSignIfConfigured(filePath);

  // Evidence file
  // R51: saveEvidenceFile is positional (networkCidr, hostIp, fileName,
  // content) — see evidence.js. The target here is a cluster name, used
  // as the host component the way the other scanners do.
  try {
    await saveEvidenceFile('scans', target, `${scanId}.json`, record);
  } catch (err) {
    logger.warn('KUBEAUDIT', `Could not save evidence file: ${err.message}`);
  }

  return { ...record, filePath };
}

/**
 * List saved KubeAudit scans
 * @returns {Promise<Array<object>>}
 */
export async function listSavedKubeAudits() {
  await ensureVigilanteConfig();
  const kubeauditDir = getVigilanteKubeAuditDir();
  try {
    const files = await fs.readdir(kubeauditDir);
    const results = [];
    for (const f of files) {
      if (f.endsWith('.json') && !f.endsWith('.sig') && !f.endsWith('.asc')) {
        const fullPath = path.join(kubeauditDir, f);
        try {
          const content = await fs.readFile(fullPath, 'utf8');
          const parsed = JSON.parse(content);
          results.push({
            id: parsed.id || f.replace('.json', ''),
            target: parsed.target || 'cluster',
            tool: parsed.tool || 'kube-bench',
            timestamp: parsed.timestamp || '',
            synthetic: parsed.synthetic === true,
            runner: parsed.runner || 'unknown',
            status: parsed.status || 'UNKNOWN',
            error: parsed.error || null,
            filePath: fullPath
          });
        } catch {
          // ignore corrupted files
        }
      }
    }
    return results.sort((a, b) => (b.timestamp || '').localeCompare(a.timestamp || ''));
  } catch {
    return [];
  }
}
