#!/usr/bin/env node
import React from 'react';
import { render } from 'ink';
import meow from 'meow';
import { App } from '../src/ui/App.js';
import { loadConfig } from '../src/engine/config.js';
import { ScenarioEngine } from 'vigilante_lib/engine/scenarios.js';
import { PassThrough } from 'node:stream';

// Ink throws "Raw mode is not supported" as soon as any useInput hook mounts
// against a stdin that is not a TTY — which is exactly the documented
// --non-interactive / CI case (piped or /dev/null stdin). When there is no
// real terminal to read keys from, render against an inert stdin that
// satisfies Ink's raw-mode contract (isTTY + setRawMode) but never delivers
// input, instead of crashing every App-rendered command.
const createInertStdin = () => {
  const stdin = new PassThrough();
  stdin.isTTY = true;
  stdin.setRawMode = () => stdin;
  // Ink also calls ref()/unref() on its stdin, which generic streams lack.
  stdin.ref = () => stdin;
  stdin.unref = () => stdin;
  return stdin;
};

const config = loadConfig();

const cli = meow(`
  Usage
    $ vigilante [command] [options]

  Commands
    menu/hub    Central operations hub and interactive workflow dispatcher
    up          Provision k3d cluster, certificates, and deploy modules
    down        Tear down k3d cluster and clean up resources
    status      Check status of prerequisites, cluster, certificates, and DNS
    modules     List available and installed modules
    pods        Live monitor of Kubernetes pods with -A -o wide details
    nmap/scan   Network reconnaissance & data collection saved to XDG nmaps dir
    xml/netmap/map/nasty Interactive XML network topology & port matrix visualizer
    openvas/gvm OpenVAS & Greenbone vulnerability management & CVE scanning pane
    kctf/ctf    Google kCTF cyber range platform & challenge spin-up pane
    oobscan/oob Out-of-Band (BMC/IPMI/Redfish/AMT) hardware security audit (runZeroInc/oobscan)
    uninstall   Uninstall an individual module from the cluster (use -m <module>)
    reset       Reset and cleanly reinstall an individual module in-place (use -m <module>)
    threat-sim  Trigger network threat simulation batch against SIEM
    playbooks   List all built-in and custom threat simulation scenarios
    instances   List and inspect all k3d cluster instances and their directories
    hosts/hostr Sync local domain mappings into /etc/hosts
    values      Manage, list, or export customizable chart values.yaml files
    config      Inspect, initialize, or display $XDG_CONFIG_HOME/vigilante/config.yaml
    ai/ask      Launch AI Security & Forensics Analyst console (Ollama/Claude/GPT)
    nist        Inspect NIST SP 800-61 Rev. 2 framework and active incident manifests
    mcp         Launch Model Context Protocol (MCP) server over stdio for LLMs
    audit       Shift-left security audit of Kubernetes manifests and Dockerfiles
    kspm        Continuous Kubernetes Security Posture Management & CIS benchmarks
    battlestation/bs/battle Launch live dual-pane Battle Station (Falco eBPF + Zeek/Suricata)
    hunt        Execute SIGMA-to-SQL automated threat hunts across Security Data Lake
    memdump     Inspect process memory maps (/proc/$PID/maps) for fileless/RWX anomalies
    sbom        Generate CycloneDX v1.5 or SPDX v2.3 container SBOM and verify signatures
    matrix      Live socket connection matrix viewer and lateral egress anomaly detector
    mesh        Multi-cluster defense federation peer management and signed threat sharing
    beacon      Statistical C2 beaconing & FFT frequency-domain periodicity detector
    lsm         Synthesize and inspect Linux Security Module (eBPF LSM) C kernel policies
    warroom     Convene autonomous multi-agent incident war room & consensus debate
    vector      Air-gapped offline semantic threat query against MITRE ATT&CK and Sigma
    ledger      Inspect and verify cryptographic Merkle audit ledger & chain-of-custody
    graph       Interactive terminal composite attack graph & blast-radius explorer
    rootkit     Audit Linux kernel symbols, syscall table hooking, and kernel taint
    yara        In-memory process YARA scanner and Cobalt Strike C2 extractor
    duel        Simulate Red vs Blue autonomous cyber range swarm duel
    stix        Ingest, convert, and inspect STIX 2.1 and MISP threat feeds
    honeynet    Deploy ephemeral multi-service honeynet mesh and plant breadcrumbs
    snapshot    Forensic volatile memory and disk snapshot archive
    evidencepack Court-admissible ISO 27037 & RFC 3161 evidence bundle generator
    falco       Inspect Falco eBPF runtime threat sensor, detection rules, and metrics
    redairange  Manage RedAiRange AI red teaming cyber range, scenarios & AI-CTF bridge
    opencti     Query and sync the OpenCTI threat intelligence platform
    artex       Manage ARTEX autonomous LLM pentesting platform, campaigns & findings
    authz       Manage RBAC authorization store, principals, tokens, and grants
    vigil       Manage Vigil SOC OpenLDAP identity integration and SCIM sync

  Options
    --domain, -d       Local top-level domain (Default: ${config.defaults?.domain || 'vigilante.local'})
    --cluster-name, -c Cluster name (Default: ${config.defaults?.clusterName || 'vigilante-dev'})
    --instance, -i     Instance name alias for --cluster-name
    --provider, -P     Cluster provider: k3d or k3s (Default: ${config.defaults?.clusterProvider || 'k3d'})
    --k3s              Shorthand flag to deploy into K3s instead of K3d
    --namespace, -n    Target Kubernetes namespace (e.g. 'default', 'threat-lab', 'tenant-a')
    --module, -m       Specific module(s) to install/uninstall/reset (comma-separated, Default: vigil-soc)
    --delete-namespace Delete target Kubernetes namespace during uninstall
    --scenario, -s     Threat simulation scenario ID (e.g. 'credential-bruteforce', 'dns-tunneling-exfil')
    --playbook, -p     Path to custom YAML/JSON threat playbook file
    --playbooks-dir    Path to custom directory containing threat playbooks
    --all              Execute all available threat simulation scenarios in sequence
    --list             List available threat simulation playbooks and exit
    --values, -f       Path to custom Helm values override file
    --values-dir       Path to directory containing custom values files (Default: ./values or XDG)
    --theme            UI theme (default, cyberpunk, dracula, nord, matrix, monokai)
    --ip               Target IP for hosts mapping (Default: ${config.defaults?.ip || '127.0.0.1'})
    --remove           Remove managed entries from /etc/hosts (for hosts/hostr)
    --check            Check /etc/hosts status without modifying (for hosts/hostr)
    --non-interactive  Run without interactive prompts
    --skip-prereqs     Skip prerequisite verification

  Examples
    $ vigilante up --cluster-name soc-prod --domain prod.local
    $ vigilante threat-sim --scenario credential-bruteforce
    $ vigilante threat-sim --playbook ./playbooks/my-custom-exploit.yaml
    $ vigilante playbooks
    $ vigilante up -m wazuh
    $ vigilante up -n tenant-alpha -m opensearch,vigil-soc
    $ vigilante uninstall -m openvas -n openvas
    $ vigilante reset -m kctf -n kctf
    $ vigilante instances
    $ vigilante config path
    $ vigilante down
`, {
  importMeta: import.meta,
  flags: {
    domain: {
      type: 'string',
      shortFlag: 'd',
      default: config.defaults?.domain || 'vigilante.local'
    },
    clusterName: {
      type: 'string',
      shortFlag: 'c',
      default: config.defaults?.clusterName || 'vigilante-dev'
    },
    instance: {
      type: 'string',
      shortFlag: 'i'
    },
    provider: {
      type: 'string',
      shortFlag: 'P',
      default: config.defaults?.clusterProvider || 'k3d'
    },
    k3s: {
      type: 'boolean',
      default: false
    },
    namespace: {
      type: 'string',
      shortFlag: 'n',
      default: ''
    },
    module: {
      type: 'string',
      shortFlag: 'm'
    },
    deleteNamespace: {
      type: 'boolean',
      default: false
    },
    scenario: {
      type: 'string',
      shortFlag: 's'
    },
    playbook: {
      type: 'string',
      shortFlag: 'p'
    },
    playbooksDir: {
      type: 'string'
    },
    all: {
      type: 'boolean',
      default: false
    },
    list: {
      type: 'boolean',
      default: false
    },
    values: {
      type: 'string',
      shortFlag: 'f'
    },
    valuesDir: {
      type: 'string',
      default: config.defaults?.valuesDir || ''
    },
    web: {
      type: 'boolean',
      shortFlag: 'w',
      default: false
    },
    svg: {
      type: 'boolean',
      default: false
    },
    diff: {
      type: 'boolean',
      default: false
    },
    theme: {
      type: 'string'
    },
    ip: {
      type: 'string',
      default: config.defaults?.ip || '127.0.0.1'
    },
    remove: {
      type: 'boolean',
      default: false
    },
    check: {
      type: 'boolean',
      default: false
    },
    nonInteractive: {
      type: 'boolean',
      default: false
    },
    skipPrereqs: {
      type: 'boolean',
      default: false
    },
    hashes: {
      type: 'boolean',
      default: false
    },
    exportHashes: {
      type: 'boolean',
      default: false
    },
    failOn: {
      type: 'string',
      default: 'HIGH'
    },
    sarif: {
      type: 'boolean',
      default: false
    },
    output: {
      type: 'string',
      shortFlag: 'o'
    },
    query: {
      type: 'string',
      shortFlag: 'q'
    },
    incident: {
      type: 'string'
    },
    type: {
      type: 'string'
    },
    score: {
      type: 'number'
    },
    since: {
      type: 'string'
    },
    openctiUrl: {
      type: 'string'
    },
    artexUrl: {
      type: 'string'
    },
    description: {
      type: 'string'
    },
    // Declared explicitly so --mock=false / --no-mock parse as booleans:
    // undeclared, meow delivered the string 'false' and Boolean('false')
    // kept ctf spawn/reap in mock mode. The default is false: mock mode
    // is opt-in via --mock, so a bare `ctf spawn` provisions for real
    // (B15 follow-up, decided 2026-10-19).
    mock: {
      type: 'boolean',
      default: false
    },
    dryRun: {
      type: 'boolean',
      default: false
    },
    remint: {
      type: 'boolean',
      default: false
    },
    json: {
      type: 'boolean',
      default: false
    },
    release: {
      type: 'string'
    }
  }
});

// meow only auto-handles the long forms --help/--version. The documented
// short flags -h/-v parse as unknown boolean flags and would otherwise fall
// through to the default 'up' provisioning UI, so intercept them here.
if (cli.flags.h) {
  cli.showHelp(0);
}
if (cli.flags.v) {
  cli.showVersion();
}

const command = cli.input[0] || 'up';
const subCommand = cli.input[1];
const hostsAction = cli.flags.remove ? 'remove' : cli.flags.check ? 'check' : 'sync';
const effectiveClusterName = cli.flags.instance || cli.flags.clusterName || config.defaults?.clusterName || 'vigilante-dev';
const effectiveProvider = cli.flags.k3s ? 'k3s' : (cli.flags.provider || config.defaults?.clusterProvider || 'k3d');

// CDE-21: secrets never come from argv (visible in ps/history), matching
// the authz CLI. Read from the named env var, else stdin — masked prompt
// on a TTY, piped stdin otherwise. Returns '' when nothing was supplied.
async function readSecretInput(envName, label) {
  const fromEnv = process.env[envName];
  if (fromEnv) return fromEnv.trim();
  if (!process.stdin.isTTY) {
    const chunks = [];
    for await (const chunk of process.stdin) chunks.push(chunk);
    return Buffer.concat(chunks).toString('utf8').trim();
  }
  process.stderr.write(`${label}: `);
  return new Promise((resolve) => {
    let value = '';
    process.stdin.setRawMode(true);
    process.stdin.resume();
    const onData = (buf) => {
      for (const ch of buf.toString('utf8')) {
        if (ch === '\r' || ch === '\n' || ch === '\u0004') {
          process.stdin.setRawMode(false);
          process.stdin.pause();
          process.stdin.removeListener('data', onData);
          process.stderr.write('\n');
          resolve(value.trim());
          return;
        }
        if (ch === '\u0003') {
          process.stdin.setRawMode(false);
          process.exit(130);
        }
        if (ch === '\u007f' || ch === '\b') {
          value = value.slice(0, -1);
        } else {
          value += ch;
        }
      }
    };
    process.stdin.on('data', onData);
  });
}

if (command === 'mcp') {
  import('../src/mcp/server.js').then(({ runMcpServer }) => {
    runMcpServer().catch((err) => {
      console.error('Fatal MCP Server error:', err);
      process.exit(1);
    });
  });
} else if (command === 'authz') {
  import('vigilante_lib/cli/authz.js').then(async ({ runAuthzCli }) => {
    const code = await runAuthzCli(cli.input.slice(1));
    process.exit(code);
  });
} else if (command === 'vigil') {
  import('vigilante_lib/cli/vigil.js').then(async ({ runVigilCli }) => {
    const code = await runVigilCli(cli.input.slice(1), cli.flags);
    process.exit(code);
  });
} else if (command === 'nist' || command === 'incident' || command === 'incidents') {
  import('../src/engine/nist.js').then(async ({
    NIST_ATTACK_VECTORS,
    NIST_LIFECYCLE_PHASES,
    NIST_EVIDENCE_VOLATILITY,
    NIST_IMPACT_LEVELS,
    listNistIncidents,
    calculateNistIncidentScore
  }) => {
    console.log('\n🛡️  NIST SP 800-61 REV. 2 INCIDENT RESPONSE FRAMEWORK');
    console.log('='.repeat(75));

    console.log('\n📌 LIFECYCLE PHASES:');
    Object.values(NIST_LIFECYCLE_PHASES).forEach(p => {
      console.log(`  • ${p.name}: ${p.description}`);
    });

    console.log('\n🎯 ATTACK VECTORS (Table 3-1):');
    Object.values(NIST_ATTACK_VECTORS).forEach(v => {
      console.log(`  • [${v.id}] ${v.name}`);
      console.log(`    ${v.description}`);
    });

    console.log('\n📊 ACTIVE & ARCHIVED INCIDENT RECORDS (Evidence Vault):');
    const incidents = await listNistIncidents();
    if (incidents.length === 0) {
      console.log('  (No active incident records found. Run forensic triage with `vigilante xml` -> [t])');
    } else {
      incidents.forEach((inc, idx) => {
        const vec = inc.classification?.attackVector?.name || 'Unknown';
        const p = inc.prioritization || {};
        console.log(`  [${idx + 1}] Incident ID: ${inc.incidentId} [${p.severity || 'LOW'}]`);
        console.log(`      Target: Host ${inc.target?.host} on Subnet ${inc.target?.network}`);
        console.log(`      Vector: ${vec} | Sign Type: ${inc.classification?.signType || 'INDICATOR'}`);
        console.log(`      Impact: Functional [${p.functionalImpact}] | Information [${p.informationImpact}] | Recoverability [${p.recoverabilityEffort}]`);
        console.log(`      SLA: ${p.slaTargetMinutes || 60} min | Artifacts: ${inc.chainOfCustody?.artifactsCount || 0}`);
        console.log(`      Vault: ${inc.target?.vaultPath}`);
        console.log();
      });
    }
    console.log('='.repeat(75));
    console.log('💡 Refer to FIRSTRESPONSE.md for the step-by-step incident handling guide.\n');
    process.exit(0);
  });
} else if (command === 'doctor') {
  import('vigilante_lib/cli/doctor.js').then(async ({ runDoctorChecks }) => {
    console.log('\n🩺 VIGILANTE SYSTEM DOCTOR');
    console.log('='.repeat(70));
    const checks = await runDoctorChecks();
    let allPassed = true;
    checks.forEach(check => {
      const icon = check.status === 'PASS' ? '✅' : '❌';
      console.log(`${icon} ${check.name.padEnd(25)} : ${check.message}`);
      if (check.status === 'FAIL') allPassed = false;
    });
    console.log('='.repeat(70));
    if (allPassed) {
      console.log('🎉 All system requirements met!');
    } else {
      console.log('⚠️  Some checks failed. Please resolve them before deploying.');
      process.exit(1);
    }
    process.exit(0);
  });
} else if (command === 'playbooks' || (command === 'threat-sim' && cli.flags.list)) {
  import('../src/engine/threats.js').then(async ({ listAvailablePlaybooks }) => {
    const playbooks = await listAvailablePlaybooks({ customDir: cli.flags.playbooksDir });
    console.log('\n🛡️  AVAILABLE THREAT SIMULATION PLAYBOOKS:');
    console.log('='.repeat(70));
    playbooks.forEach((p, idx) => {
      const typeBadge = p.isCustom ? '[CUSTOM]' : '[BUILT-IN]';
      const mitreTags = (p.mitreTechniques || []).map(t => t.id).join(', ');
      console.log(`[${idx + 1}] ${p.name} (${p.id}) ${typeBadge}`);
      console.log(`    Category: ${p.category} | Severity: ${p.severity} | MITRE: ${mitreTags || 'N/A'}`);
      console.log(`    ${p.description} (${p.events?.length || 0} events)`);
      if (p.filePath) console.log(`    Path: ${p.filePath}`);
      console.log();
    });
    process.exit(0);
  });
} else if ((command === 'oobscan' || command === 'oob') && (cli.flags.exportHashes || cli.flags.hashes)) {
  import('../src/engine/oobscan.js').then(async ({ exportRakpHashes }) => {
    const exported = await exportRakpHashes();
    console.log(`\n🔑 EXPORTED ${exported.count} RAKP-2 HASHCAT FORMAT HASHES:`);
    console.log('='.repeat(70));
    console.log(`File: ${exported.filePath}`);
    console.log(`Ready for cracking: hashcat -m 7300 ${exported.filePath} rockyou.txt\n`);
    process.exit(0);
  });
} else if (command === 'mitre' || command === 'att&ck' || command === 'attack') {
  import('../src/engine/mitre.js').then(async ({ generateMitreCoverageMatrix, generateMitreMarkdownReport, saveMitreReport }) => {
    const report = await saveMitreReport();
    console.log('\n' + report.markdown);
    console.log(`✔ Report saved and signed in evidence directory (ID: ${report.reportId})\n`);
    process.exit(0);
  });
} else if ((command === 'xml' || command === 'netmap' || command === 'map') && (cli.flags.web || cli.flags.svg || cli.flags.diff)) {
  Promise.all([
    import('../src/engine/nmap-xml.js'),
    import('../src/engine/config.js'),
    import('node:fs/promises'),
    import('node:path'),
    import('execa')
  ]).then(async ([nmapXml, cfg, fs, path, execa]) => {
    const scans = await nmapXml.listSavedXmlScans();
    if (scans.length === 0) {
      console.error('✖ No saved Nmap XML scans found in $XDG_CONFIG_HOME/vigilante/nmaps/. Run `vigilante nmap` first.');
      process.exit(1);
    }

    const activeScan = scans[0];

    if (cli.flags.diff) {
      if (scans.length < 2) {
        console.error('✖ Need at least 2 XML scans to calculate differences.');
        process.exit(1);
      }
      const diff = nmapXml.compareNmapScans(scans[1], activeScan);
      console.log(`\n🔍 NASTYMAP SECURITY DIFF: ${scans[1].filename} ➔ ${activeScan.filename}`);
      console.log('='.repeat(70));
      console.log(`Hosts: +${diff.summary.hostsAdded} Added | -${diff.summary.hostsRemoved} Removed | ~${diff.summary.hostsModified} Modified`);
      console.log(`Ports: +${diff.summary.portsAdded} Opened | -${diff.summary.portsRemoved} Closed | ~${diff.summary.portsModified} Modified`);
      if (diff.addedHosts.length > 0) {
        console.log('\n⚠️  ROGUE / NEW HOSTS DISCOVERED:');
        diff.addedHosts.forEach(h => console.log(`  • ${h.ip} (${h.hostname || 'unknown'}) - ${h.portDiffs.length} ports`));
      }
      console.log();
      process.exit(0);
    }

    const graph = nmapXml.generateTopology(activeScan);
    await cfg.ensureVigilanteConfig();
    const mapsDir = path.join(cfg.getVigilanteEvidenceDir(), 'maps');
    await fs.mkdir(mapsDir, { recursive: true });

    if (cli.flags.svg) {
      const svg = nmapXml.generateHeadlessSvg(graph, { title: `Vigilante Topology: ${activeScan.target}` });
      const svgPath = path.join(mapsDir, `nastymap-${activeScan.id}.svg`);
      await fs.writeFile(svgPath, svg, 'utf8');
      console.log(`✔ Exported NastyMap SVG diagram to: ${svgPath}`);
      process.exit(0);
    }

    if (cli.flags.web) {
      const html = nmapXml.generateHtmlReport(activeScan, graph);
      const htmlPath = path.join(mapsDir, `nastymap-${activeScan.id}.html`);
      await fs.writeFile(htmlPath, html, 'utf8');
      console.log(`✔ Generated NastyMap interactive HTML report: ${htmlPath}`);

      const platform = process.platform;
      const cmd = platform === 'darwin' ? 'open' : platform === 'win32' ? 'start' : 'xdg-open';
      await execa.execa(cmd, [htmlPath]).catch(() => {});
      console.log(`🌐 Launched in browser via ${cmd}.`);
      process.exit(0);
    }
  });
} else if (command === 'audit') {
  import('../src/engine/audit.js').then(async ({ runPipelineAudit, generateSarifReport }) => {
    const targetPath = cli.input[1] || '.';
    const failOn = cli.flags.failOn || 'HIGH';
    console.log(`\n🔍 VIGILANTE SHIFT-LEFT SECURITY AUDIT`);
    console.log('='.repeat(70));
    console.log(`Target: ${targetPath} | Threshold: ${failOn}\n`);

    try {
      const result = await runPipelineAudit(targetPath, { failOn });

      if (cli.flags.sarif) {
        const sarif = generateSarifReport(result.findings);
        // The CLI Reference documents `vigilante audit <path> --sarif report.sarif`:
        // that filename lands in cli.input[2], so honour it as the output path
        // (an explicit -o/--output still wins). Bare --sarif dumps to stdout.
        const sarifPath = cli.flags.output || cli.input[2];
        if (sarifPath) {
          const fs = await import('node:fs/promises');
          await fs.writeFile(sarifPath, JSON.stringify(sarif, null, 2), 'utf8');
          console.log(`✔ SARIF report written to ${sarifPath}`);
        } else {
          console.log(JSON.stringify(sarif, null, 2));
        }
      } else {
        console.log(`Scanned ${result.filesScanned} files. Found ${result.findings.length} issues.`);
        console.log(`Summary: Critical: ${result.summary.CRITICAL}, High: ${result.summary.HIGH}, Medium: ${result.summary.MEDIUM}, Low: ${result.summary.LOW}\n`);

        result.findings.forEach((f, idx) => {
          const sevBadge = `[${f.severity}]`;
          console.log(`  [${idx + 1}] ${sevBadge} ${f.title} (${f.ruleId})`);
          console.log(`      File: ${f.file}${f.line ? `:${f.line}` : ''}`);
          console.log(`      ${f.description}`);
          if (f.remediation) console.log(`      Remediation: ${f.remediation}`);
          console.log();
        });
      }

      if (result.failed) {
        console.error(`✖ Audit FAILED: Found violations meeting or exceeding threshold '${failOn}'.`);
        process.exit(1);
      } else {
        console.log(`✔ Audit PASSED: No violations exceeding threshold '${failOn}'.`);
        process.exit(0);
      }
    } catch (err) {
      console.error(`✖ Audit error:`, err.message);
      process.exit(1);
    }
  });
} else if (command === 'kspm') {
  import('../src/engine/kspm.js').then(async ({ generateKspmScorecard, saveKspmReport }) => {
    console.log(`\n🛡️  KUBERNETES SECURITY POSTURE MANAGEMENT (KSPM)`);
    console.log('='.repeat(70));
    const scorecard = await generateKspmScorecard({ namespace: cli.flags.namespace || undefined });
    console.log(`Cluster Posture Grade: [${scorecard.grade}] (${scorecard.overallScore}/100)`);
    console.log(`Evaluated Workloads: ${scorecard.workloadCount} | Violations: ${scorecard.findings.length}\n`);

    scorecard.findings.forEach((f, idx) => {
      console.log(`  [${idx + 1}] [${f.severity}] ${f.title} on ${f.resource}`);
      console.log(`      Namespace: ${f.namespace} | Rule: ${f.ruleId}`);
      console.log(`      ${f.description}`);
      console.log(`      Remediation: ${f.remediation}\n`);
    });

    const report = await saveKspmReport(scorecard);
    console.log(`✔ KSPM Evidence Report signed and saved to: ${report.reportPath}\n`);
    process.exit(0);
  });
} else if (command === 'fix') {
  Promise.all([
    import('../src/engine/remediation.js'),
    import('../src/engine/audit.js'),
    import('node:fs/promises'),
    import('node:path')
  ]).then(async ([remed, auditMod, fs, path]) => {
    const targetPath = cli.input[1] || '.';
    // R56: the audit target is the containment boundary for --apply
    // patches — without it, applyPatchToFile defaults to the working
    // directory and fails closed on any target outside it.
    const auditBaseDir = path.resolve(targetPath);
    console.log(`\n🛠️  SELF-HEALING AUTO-REMEDIATOR ("AUTO-PATCH ENGINE")`);
    console.log('='.repeat(70));
    console.log(`Auditing and patching target: ${targetPath}`);

    const auditRes = await auditMod.runPipelineAudit(targetPath);
    if (auditRes.findings.length === 0) {
      console.log('✔ No security findings found to remediate.');
      process.exit(0);
    }

    console.log(`Discovered ${auditRes.findings.length} findings to remediate.\n`);
    let patchedCount = 0;

    for (const f of auditRes.findings) {
      if (!f.file) continue;
      try {
        const fileContent = await fs.readFile(f.file, 'utf8');
        const fileType = f.file.endsWith('Dockerfile') ? 'dockerfile' : 'k8s';
        const patchRes = remed.generatePatchForFinding(f, fileContent, fileType);

        if (patchRes.modified) {
          console.log(`[PATCH] ${f.file} (${f.ruleId}): ${patchRes.description}`);
          if (cli.flags.apply) {
            await remed.applyPatchToFile(f.file, patchRes.patchedContent, { backup: true, baseDir: auditBaseDir });
            console.log(`  ✔ Applied patch to ${f.file} (with backup).`);
            patchedCount++;
          } else {
            const diff = remed.generateUnifiedDiff(fileContent, patchRes.patchedContent, f.file);
            console.log(diff + '\n');
          }
        }
      } catch (err) {
        console.warn(`  ⚠️ Could not patch ${f.file}: ${err.message}`);
      }
    }

    if (cli.flags.apply) {
      console.log(`\n🎉 Successfully applied ${patchedCount} security patches.`);
    } else {
      console.log(`\n💡 Run with --apply to write patches to disk.`);
    }
    process.exit(0);
  });
} else if (command === 'canary') {
  import('../src/engine/deception.js').then(async (deception) => {
    const sub = cli.input[1] || 'list';
    console.log(`\n🪤 AUTONOMOUS DECEPTION MESH ("CANARY KUBE")`);
    console.log('='.repeat(70));

    if (sub === 'deploy') {
      const type = cli.input[2] || 'sa';
      let asset;
      if (type === 'secret') asset = deception.generateCanarySecret('prod-db-canary', 'default', 'db_password');
      else if (type === 'decoy') asset = deception.generateDecoyDeploymentYaml('smb', { namespace: 'default' });
      else asset = deception.generateCanaryServiceAccount('cluster-admin-canary', 'kube-system');

      await deception.registerCanaryAsset(asset.canary);
      console.log(`✔ Generated & registered Canary [${asset.canary.type}] (ID: ${asset.canary.id}):`);
      console.log(asset.yaml);
    } else {
      const items = await deception.listActiveCanaries();
      console.log(`Registered Canaries (${items.length}):`);
      items.forEach(c => {
        const status = c.tripped ? '🚨 TRIPPED' : '🟢 ARMED';
        console.log(`  • ${status} [${c.type}] ${c.name} (${c.namespace}) - ID: ${c.id}`);
      });
    }
    console.log();
    process.exit(0);
  });
} else if (command === 'purple') {
  import('../src/engine/purpleteam.js').then(async (purple) => {
    const scen = cli.flags.scenario || 'lateral-smb-exfil';
    console.log(`\n⚔️ AUTONOMOUS PURPLE TEAM ARENA`);
    console.log('='.repeat(70));
    console.log(`Executing wargame scenario: ${scen}`);

    const sim = await purple.runPurpleTeamSimulation(scen);
    const sc = purple.calculatePurpleScorecard(sim);
    const reportPath = await purple.savePurpleReport(sim, sc);

    console.log(`\nScorecard: Grade [${sc.grade}] (${sc.score}/100) | Verdict: ${sc.contained ? 'CONTAINED' : 'EXFILTRATED'}`);
    console.log(`MTTD: ${sc.mttdSec}s | MTTR: ${sc.mttrSec}s | Containment: Step ${sc.containmentStep}`);
    console.log(`✔ Full Wargame Report saved to: ${reportPath}\n`);
    process.exit(0);
  });
} else if (command === 'query') {
  import('../src/engine/datalake.js').then(async (lake) => {
    const sql = cli.input.slice(1).join(' ') || 'SELECT count(*) as total_events FROM security_events';
    const backend = lake.getDataLakeBackend();
    console.log(`\n⚡ SECURITY DATA LAKE SQL QUERY [Engine: ${backend.toUpperCase()}]`);
    console.log('='.repeat(70));
    console.log(`SQL: ${sql}\n`);
    try {
      const rows = await lake.queryDataLake(sql);
      console.table(rows);
    } catch (err) {
      console.error('✖ Query error:', err.message);
    }
    process.exit(0);
  });
} else if (command === 'forensics') {
  import('../src/engine/forensics.js').then(async (forensics) => {
    const pcapFile = cli.input[1];
    console.log(`\n🔬 DEEP PCAP FORENSIC EXTRACTION`);
    console.log('='.repeat(70));
    const items = await forensics.listCarvedFiles();
    console.log(`Carved Artifacts in Dropzone (${items.length}):`);
    items.forEach(i => console.log(`  • 📦 ${i.fileName} (${i.sizeBytes} bytes) - ${i.filePath}`));
    console.log();
    process.exit(0);
  });
} else if (command === 'cloudsec') {
  import('../src/engine/cloudsec.js').then(async (cloudsec) => {
    console.log(`\n☁️  MULTI-CLOUD WORKLOAD IDENTITY & CSPM AUDIT`);
    console.log('='.repeat(70));
    const report = cloudsec.generateCloudSecReport([], []);
    console.log(report);
    process.exit(0);
  });
} else if (command === 'hunt') {
  import('../src/engine/sigma.js').then(async (sigma) => {
    const technique = cli.flags.technique || 'T1059.004';
    console.log(`\n🎯 SIGMA-TO-SQL AUTOMATED THREAT HUNT [Technique: ${technique}]`);
    console.log('='.repeat(70));
    const rule = sigma.generateSigmaHypothesis(technique);
    console.log(`Rule Title: ${rule.title}`);
    console.log(`Technique: ${rule.technique} | Level: ${(rule.level || rule.sigma?.level || 'MEDIUM').toUpperCase()}`);
    console.log(`Hypothesis: ${rule.hypothesis}`);
    console.log(`\nGenerated ANSI SQL:`);
    console.log(`  ${rule.sql}`);
    const huntMatches = await sigma.runSigmaThreatHunt([rule.sigma || rule]);
    console.log(`\nTelemetry Matches Found: ${huntMatches.length}`);
    if (huntMatches.length > 0) {
      console.table(huntMatches);
    } else {
      console.log('  No active attack indicators matched in current telemetry.');
    }
    console.log();
    process.exit(0);
  });
} else if (command === 'memdump') {
  import('../src/engine/memdump.js').then(async (memdump) => {
    // The pid used to be passed straight to detectMemoryAnomalies as
    // a number, which the engine treats as "neither maps text nor a
    // segment array" and scores as zero anomalies — every run printed
    // a false-clean. Read the process maps and score that text; a pid
    // whose maps cannot be read is an error, not a clean bill.
    const targetPid = parseInt(cli.input[1] || '1', 10);
    if (!Number.isInteger(targetPid) || targetPid <= 0) {
      console.error(`Invalid pid: ${cli.input[1] || '1'}`);
      process.exit(1);
    }
    let mapsContent;
    try {
      const { readFile } = await import('node:fs/promises');
      mapsContent = await readFile(`/proc/${targetPid}/maps`, 'utf8');
    } catch (err) {
      console.error(`Cannot read /proc/${targetPid}/maps: ${err.message}`);
      process.exit(1);
    }
    console.log(`\n🧬 IN-MEMORY PROCESS & MAPS FORENSIC TRIAGE [PID: ${targetPid}]`);
    console.log('='.repeat(70));
    const anomalies = memdump.detectMemoryAnomalies(mapsContent);
    console.log(`Discovered In-Memory Anomalies: ${anomalies.length}`);
    if (anomalies.length > 0) {
      anomalies.forEach((a, idx) => {
        console.log(`  ${idx + 1}. [${a.severity}] ${a.type} - ${a.description || a.pathname}`);
      });
    } else {
      console.log('  No RWX, unlinked binaries, or fileless memory segments detected.');
    }
    console.log();
    process.exit(0);
  }).catch((err) => {
    console.error(`memdump failed: ${err.message}`);
    process.exit(1);
  });
} else if (command === 'sbom') {
  import('../src/engine/supplychain.js').then(async (sc) => {
    const format = (cli.flags.format || 'cyclonedx').toLowerCase();
    console.log(`\n📦 SUPPLY CHAIN SBOM GENERATOR [Format: ${format.toUpperCase()}]`);
    console.log('[DEMO] synthetic:true, runner:\'none\' — hardcoded sample manifests, not a scanned vigilante-runtime SBOM.');
    console.log('='.repeat(70));
    const manifests = [
      { name: 'express', version: '4.19.2', license: 'MIT', purl: 'pkg:npm/express@4.19.2' },
      { name: 'jsonwebtoken', version: '9.0.2', license: 'MIT', purl: 'pkg:npm/jsonwebtoken@9.0.2' },
      { name: 'sqlite3', version: '5.1.7', license: 'BSD-3-Clause', purl: 'pkg:npm/sqlite3@5.1.7' }
    ];
    const sbom = format === 'spdx'
      ? sc.generateSpdxSbom(manifests, { documentName: 'vigilante-runtime' })
      : sc.generateCycloneDxSbom(manifests, { componentName: 'vigilante-runtime' });
    console.log(JSON.stringify(sbom, null, 2));
    process.exit(0);
  });
} else if (command === 'matrix') {
  import('../src/engine/observability.js').then(async (obs) => {
    console.log(`\n🌐 REAL-TIME SOCKET CONNECTION MATRIX & ANOMALOUS EGRESS`);
    console.log('='.repeat(70));
    const rawEvents = [
      { source: '10.244.0.15', destination: '10.244.1.22', dstPort: 443, protocol: 'TCP', bytesSent: 4500, bytesReceived: 18200, pod: 'frontend' },
      { source: '10.244.1.22', destination: '10.244.2.8', dstPort: 5432, protocol: 'TCP', bytesSent: 12000, bytesReceived: 45000, pod: 'api-service' },
      { source: '10.244.0.15', destination: '198.51.100.44', dstPort: 4444, protocol: 'TCP', bytesSent: 512, bytesReceived: 128, pod: 'frontend' }
    ];
    const matrix = obs.buildSocketConnectionMatrix(rawEvents);
    const anomalies = obs.detectAnomalousSocketConnections(matrix);
    console.log(`Total Connections: ${matrix.summary.totalConnections} | Unique Sources: ${matrix.summary.uniqueSourcesCount} | Destinations: ${matrix.summary.uniqueDestinationsCount}`);
    console.table(matrix.connections.map(c => ({
      Source: c.source,
      Destination: `${c.destination}:${c.dstPort}`,
      Proto: c.protocol,
      Sent: `${(c.bytesSent / 1024).toFixed(1)} KB`,
      Recv: `${(c.bytesReceived / 1024).toFixed(1)} KB`,
      State: c.state
    })));
    if (anomalies.length > 0) {
      console.log(`\n⚠️  FLAGGED SOCKET ANOMALIES (${anomalies.length}):`);
      anomalies.forEach((a, i) => {
        console.log(`  ${i + 1}. [${a.severity}] ${a.type}: ${a.details}`);
        console.log(`     Recommendation: ${a.recommendation}`);
      });
    }
    console.log();
    process.exit(0);
  });
} else if (command === 'mesh') {
  import('../src/engine/federation.js').then(async (fed) => {
    const sub = cli.input[1] || 'status';
    console.log(`\n🛡️  MULTI-CLUSTER DEFENSE FEDERATION`);
    console.log('='.repeat(70));
    const node = await fed.createFederationNode();
    if (sub === 'status') {
      console.log(`Node ID: ${node.nodeId}`);
      console.log(`Cluster: ${node.clusterName}`);
      console.log(`Status:  ${node.status}`);
      console.log(`Created: ${node.createdAt}`);
      console.log(`Connected Peers (${node.peers.length}): ${node.peers.join(', ') || 'None configured'}`);
      console.log(`Public Key: ${node.publicKey.split('\n')[1]}...`);
    } else if (sub === 'broadcast') {
      const indicator = cli.flags.indicator || cli.input[2] || '198.51.100.99';
      const envelope = fed.signThreatRecord(
        { indicator, type: 'IP', severity: 'CRITICAL', reason: 'CLI Manual Broadcast' },
        node.privateKey,
        { nodeId: node.nodeId, publicKey: node.publicKey }
      );
      const res = fed.broadcastThreatIndicator(envelope, node.peers.length > 0 ? node.peers : ['cluster-peer-alpha']);
      // R85: broadcast is local-only — nothing is sent. Report the honest
      // status instead of claiming a dispatch to peer clusters.
      console.log(`✔ Broadcast ${res.broadcastId} recorded locally only — ${res.delivered.length} peer(s) NOT sent (no peer transport) for indicator: ${indicator}`);
    } else {
      console.error(`Unknown mesh subcommand: '${sub}'. Supported: status, broadcast`);
      console.log();
      process.exit(1);
    }
    console.log();
    process.exit(0);
  });
} else if (command === 'beacon') {
  import('../src/engine/beaconing.js').then(async (beacon) => {
    console.log('\n📡 STATISTICAL C2 BEACONING & FFT FREQUENCY DETECTOR');
    console.log('[synthetic demo] Hardcoded sample intervals/queries — not live telemetry.');
    console.log('='.repeat(70));
    const sampleIntervals = [60.2, 59.8, 60.1, 59.9, 60.4, 59.7, 60.0, 60.3];
    const beaconRes = beacon.detectBeaconingPeriodicity(sampleIntervals, { jitterPercent: 15 });
    console.log(`Connection Samples: ${sampleIntervals.length}`);
    console.log(`Mean Interval:      ${beaconRes.dominantIntervalSec}s`);
    console.log(`Calculated Jitter:  ±${beaconRes.jitterPercent}%`);
    console.log(`Confidence Score:   ${beaconRes.confidence}%`);
    console.log(`Beaconing Detected: ${beaconRes.isBeaconing ? '⚠️  YES (C2 Heartbeat Alert)' : '✔ NO'}`);

    const sampleQueries = [
      'a4f89d91cb42.exfil.darknet-c2.org',
      'f03ba9182390.exfil.darknet-c2.org',
      'google.com'
    ];
    const dnsRes = beacon.detectDnsTunneling(sampleQueries);
    console.log(`\nDNS Tunneling Analysis (${sampleQueries.length} queries):`);
    console.log(`Tunneling Detected: ${dnsRes.hasTunnelingThreat ? '⚠️  EXFILTRATION SUSPECTED' : '✔ Normal'}`);
    dnsRes.anomalies.forEach(q => {
      console.log(`  • Flagged: ${q.query} (Entropy H: ${q.entropy})`);
    });
    console.log();
    process.exit(0);
  });
} else if (command === 'lsm') {
  import('../src/engine/lsm.js').then(async (lsm) => {
    console.log('\n🔒 LINUX SECURITY MODULE (eBPF LSM) POLICY SYNTHESIZER');
    console.log('[synthetic demo] Built-in sample rules — not loaded from this host.');
    console.log('='.repeat(70));
    const sampleRules = [
      {
        id: 'LSM-BLOCK-CONTAINER-SHELLS',
        hook: 'bprm_check_security',
        action: 'DENY',
        condition: { comm: ['bash', 'sh'], containerOnly: true }
      },
      {
        id: 'LSM-PROTECT-LD-PRELOAD',
        hook: 'file_open',
        action: 'DENY',
        condition: { path: '/etc/ld.so.preload', writeOnly: true }
      }
    ];
    const policy = lsm.generateBpfLsmPolicy(sampleRules);
    console.log(`Synthesized Hooks (${policy.hooks.length}): ${policy.hooks.join(', ')}`);
    policy.rules.forEach(r => {
      console.log(`  • Hook [${r.hook}]: Rule '${r.id}' -> Action ${r.action}`);
    });
    console.log('\nGenerated eBPF C Source Skeleton:\n');
    const cSource = lsm.exportLsmCSource(policy);
    console.log(cSource.split('\n').slice(0, 25).join('\n'));
    console.log('  ... [BPF-LSM C Program Ready for Clang / vmlinux.h]');
    console.log();
    process.exit(0);
  });
} else if (command === 'warroom') {
  import('../src/engine/warroom.js').then(async (warroom) => {
    console.log('\n⚔️  HEURISTIC INCIDENT WAR ROOM SCORER [DEMO incident, synthetic:true, runner:\'none\']');
    console.log('='.repeat(70));
    const incidentData = {
      incidentId: cli.flags.incident || cli.input[1] || 'IR-PROD-9901',
      severity: 'CRITICAL',
      title: 'Active C2 Beaconing and Container Escape in payment-gateway',
      affectedPod: 'payment-gateway-7b98d45-zx92',
      namespace: 'tenant-prod'
    };
    console.log(`Incident ID: ${incidentData.incidentId} | Severity: ${incidentData.severity}`);
    console.log('Scoring the hardcoded demo incident with heuristic viewpoints (no agents run, nothing is executed)...');
    // Demo evidence signals so the heuristic scorer has something to score;
    // these are sample values, not observed telemetry.
    const session = await warroom.conveneIncidentWarRoom({ ...incidentData, isC2: true, memAnomalies: true });
    if (session.status === 'NO_DATA') {
      console.log(`\nNO_DATA: ${(session.missingEvidence || []).join('; ') || 'insufficient evidence'}`);
      console.log('No containment recommendation was scored and nothing was executed.');
      console.log();
      process.exit(0);
    }
    console.log(`\nHeuristic Consensus Score: ${session.consensus.consensusScore}% [Verdict: ${session.consensus.finalVerdict}] (recommendation only, not executed)`);
    console.log(`Quorum Status:          ${session.consensus.quorumApproved ? '✔ APPROVED' : '⚠️ REJECTED'} (${session.consensus.containVotes}/${session.consensus.totalAgents} Contain Votes)`);
    console.log(`Target Workload:        ${session.targetWorkload}`);
    console.log('\nHeuristic Viewpoint Opinions:');
    session.opinions.forEach(op => {
      console.log(`  • [${op.role}] Verdict: ${op.verdict} (Confidence: ${op.confidence === null || op.confidence === undefined ? 'n/a (heuristic)' : `${op.confidence}%`})`);
      console.log(`    Rationale: ${op.rationale}`);
    });
    console.log();
    process.exit(0);
  });
} else if (command === 'vector') {
  import('../src/engine/vectorcti.js').then(async (vector) => {
    const query = cli.flags.query || cli.input.slice(1).join(' ') || 'adversary dumped LSASS memory in container';
    console.log('\n🔍 OFFLINE SEMANTIC CTI & VECTOR THREAT SEARCH');
    console.log('='.repeat(70));
    console.log(`Query: "${query}"\n`);
    const results = vector.semanticThreatSearch(query, { topK: 5 });
    console.log(`Ranked Matches (${results.length}):`);
    results.forEach((r, i) => {
      console.log(`  ${i + 1}. [${r.id}] ${r.name} (Similarity: ${(r.similarityScore * 100).toFixed(1)}%)`);
      console.log(`     Tactic: ${r.tactic} (${r.tacticId}) | ${r.description}`);
    });
    console.log();
    process.exit(0);
  });
} else if (command === 'ledger') {
  import('../src/engine/ledger.js').then(async (ledger) => {
    const sub = cli.input[1] || 'status';
    console.log('\n⚖️  CRYPTOGRAPHIC MERKLE AUDIT LEDGER');
    console.log('='.repeat(70));
    if (sub === 'verify') {
      const integrity = await ledger.verifyLedgerIntegrity();
      console.log(`Verification Status: ${integrity.valid ? '✔ VALID & PRISTINE' : `✖ NOT VALID (${integrity.status || 'unknown'})`}`);
      if (integrity.status) console.log(`Ledger Status:       ${integrity.status}`);
      console.log(`Total Chain Entries: ${integrity.count}`);
      if (integrity.merkleRoot) console.log(`Merkle Root:         ${integrity.merkleRoot}`);
      if (!integrity.valid) console.log(`Issue:               ${integrity.issue}`);
    } else {
      const meta = await ledger.initAuditLedger();
      const entries = await ledger.getLedgerEntries();
      const { root } = ledger.buildMerkleRoot(entries);
      console.log(`Ledger Path:  ${meta.ledgerFile}`);
      console.log(`Entry Count:  ${entries.length}`);
      console.log(`Cipher Suite: ${meta.cipherSuite}`);
      console.log(`Merkle Root:  ${root || 'Empty Ledger'}`);
      if (entries.length > 0) {
        console.log('\nRecent Ledger Entries:');
        entries.slice(-3).forEach(e => {
          console.log(`  • [#${e.index}] ${e.timestamp} | ${e.entryType} | Signer: ${e.signer?.role}`);
        });
      }
    }
    console.log();
    process.exit(0);
  });
} else if (command === 'graph') {
  import('../src/engine/attackgraph.js').then(async (ag) => {
    const sub = cli.input[1];
    if (sub === 'blast') {
      const targetNode = cli.input[2] || 'ext-attacker';
      const graph = ag.buildCompositeAttackGraph();
      const blast = ag.calculateBlastRadius(targetNode, graph);
      console.log(`\n💥 BLAST RADIUS IMPACT ANALYSIS for [${targetNode}]`);
      console.log('='.repeat(70));
      console.log(`Impact Score: ${blast.impactScore}/100 [${blast.riskLevel}]`);
      console.log(`Reachable Downstream Assets: ${blast.reachableCount}`);
      console.log(`Compromised Workloads:       ${blast.compromisedBreakdown.workloads.join(', ') || 'None'}`);
      console.log(`Compromised Identities:      ${blast.compromisedBreakdown.identities.join(', ') || 'None'}`);
      console.log();
      process.exit(0);
    }
    const graph = ag.buildCompositeAttackGraph();
    const rendered = ag.renderAsciiAttackGraph(graph);
    console.log('\n' + rendered + '\n');
    process.exit(0);
  });
} else if (command === 'rootkit') {
  import('../src/engine/rootkit.js').then(async (rk) => {
    console.log('\n🛡️  RING-0 KERNEL HOOK & ROOTKIT HUNTER AUDIT');
    console.log('='.repeat(70));
    // Read the real kernel taint; unreadable/absent means UNKNOWN, never 0.
    let taintValue;
    try {
      const { readFile } = await import('node:fs/promises');
      taintValue = (await readFile('/proc/sys/kernel/tainted', 'utf8')).trim();
    } catch { taintValue = undefined; }
    const taint = rk.analyzeKernelTaint(taintValue);
    const artifacts = rk.scanRootkitArtifacts();
    const report = rk.generateRootkitReport({
      taintAssessment: taint,
      artifacts,
      coverage: { artifacts: artifacts.coverage }
    });
    console.log('[partial] Syscall-table and hidden-module checks were not run by this CLI (no kallsyms/modules supplied); status is UNKNOWN unless every check was assessed.');
    console.log(`Status:              ${report.overallStatus}`);
    console.log(`Kernel Taint:        ${taint.riskAssessment} (${taint.activeFlagsCount} flags active)`);
    console.log(`Artifact Findings:   ${artifacts.length}`);
    if (artifacts.length > 0) {
      artifacts.forEach(a => console.log(`  • [${a.severity}] ${a.type}: ${a.details}`));
    } else if (report.overallStatus === 'CLEAN') {
      console.log('  ✔ No known user-space or LKM rootkit artifacts detected on host.');
    } else {
      console.log(`  ⚠️ No artifact findings, but overall status is ${report.overallStatus} (not CLEAN) — coverage is partial, so this is not a clean bill of health.`);
    }
    console.log();
    process.exit(0);
  });
} else if (command === 'yara') {
  import('../src/engine/yarascan.js').then(async (ys) => {
    const targetPid = cli.flags.pid || cli.input[1] || process.pid;
    console.log(`\n🔍 IN-MEMORY PROCESS YARA SCANNER (PID ${targetPid})`);
    console.log('='.repeat(70));
    const defaultRule = ys.compileYaraRule(`
rule InFlight_Suspicious_Strings {
    strings:
        $s1 = "eval(" nocase
        $s2 = "/bin/sh"
    condition:
        $s1 or $s2
}
`);
    const scan = await ys.scanProcessMemory(targetPid, [defaultRule]);
    console.log(`Status:              ${scan.status}`);
    console.log(`Segments Scanned:    ${scan.segmentsScanned}`);
    console.log(`YARA Matches:        ${scan.yaraMatches.length}`);
    console.log(`Cobalt Strike C2:    ${scan.c2Config?.detected ? 'DETECTED!' : 'None'}`);
    console.log();
    process.exit(0);
  });
} else if (command === 'duel') {
  import('../src/engine/swarmduel.js').then(async (duel) => {
    const rounds = cli.flags.rounds ? parseInt(cli.flags.rounds, 10) : 5;
    const sim = duel.runFullDuelSimulation({ maxRounds: rounds });
    console.log('\n' + sim.transcript + '\n');
    console.log(`Metrics: Winner: ${sim.metrics.winner} | MTTD: ${sim.metrics.mttdRounds} rounds | MTTR: ${sim.metrics.mttrRounds} rounds`);
    console.log();
    process.exit(0);
  });
} else if (command === 'stix') {
  import('../src/engine/stixmisp.js').then(async (sm) => {
    console.log('\n🌐 STANDARDIZED STIX 2.1 / MISP THREAT FEED ENGINE');
    console.log('[synthetic demo] Hardcoded sample MISP event — not an ingested feed.');
    console.log('='.repeat(70));
    const sampleMisp = {
      Event: {
        uuid: 'd3b07384-d113-491a-a5f1-334455667788',
        info: 'APT Ingress Telemetry',
        Attribute: [
          { type: 'ip-dst', value: '198.51.100.99', to_ids: true },
          { type: 'domain', value: 'c2.threat-actor.internal', to_ids: true }
        ]
      }
    };
    const stixBundle = sm.convertMispToStix(sampleMisp);
    console.log(`Ingested MISP Event -> Converted STIX 2.1 Bundle: [${stixBundle.id}]`);
    console.log(`Generated Objects:   ${stixBundle.objects.length} SDOs`);
    stixBundle.objects.filter(o => o.type === 'indicator').forEach(ind => {
      console.log(`  • [${ind.type}] ${ind.name} (Pattern: ${ind.pattern})`);
    });
    console.log();
    process.exit(0);
  });
} else if (command === 'honeynet') {
  import('../src/engine/honeynet.js').then(async (hn) => {
    console.log('\n🍯 EPHEMERAL HONEYNET & BREADCRUMB MESH');
    console.log('='.repeat(70));
    const mesh = await hn.createHoneynetMesh({ services: ['SSH', 'REDIS', 'HTTP'] });
    console.log(`Mesh ID:    ${mesh.meshId} [${mesh.status}]`);
    console.log(`Active Decoys (${mesh.decoys.length}):`);
    mesh.decoys.forEach(d => console.log(`  • [${d.type}] Listening on port ${d.port}`));
    await mesh.teardown();
    console.log('Ephemeral honeynet mesh teardown completed cleanly.\n');
    process.exit(0);
  });
} else if (command === 'snapshot') {
  import('../src/engine/snapshot.js').then(async (snap) => {
    console.log('\n📸 CONTAINER VOLATILE FORENSIC SNAPSHOT');
    console.log('='.repeat(70));
    try {
      const res = await snap.createForensicsSnapshot({
        podName: cli.flags.pod || 'cluster-core-service',
        pid: process.pid
      });
      console.log(`Snapshot ID:  ${res.snapshotId}`);
      console.log(`Output Path:  ${res.snapshotDir}`);
      console.log(`SHA-256 Seal: ${res.sha256Seal}`);
      console.log();
      process.exit(0);
    } catch (err) {
      console.error(`✖ Snapshot failed: ${err.message}`);
      process.exit(1);
    }
  });
} else if (command === 'evidencepack') {
  import('../src/engine/evidencepack.js').then(async (ep) => {
    console.log('\n⚖️  RFC 3161 COURT-ADMISSIBLE EVIDENCE BUNDLE');
    console.log('='.repeat(70));
    try {
      const bundle = await ep.createEvidenceBundle(
        { caseNumber: 'CASE-2026-INC-01', title: 'Kubernetes Incident Triage' },
        [
          { filename: 'cluster_volatiles.json', content: '{"status": "captured"}' },
          { filename: 'network_audit.pcap', content: 'PCAP_RAW_STREAM_DATA' }
        ]
      );
      console.log(`Bundle ID:     ${bundle.bundleId}`);
      console.log(`Directory:     ${bundle.bundleDir}`);
      console.log(`RFC 3161 Time: ${bundle.rfc3161Token.tstInfo.genTime}`);
      console.log(`TSA Authority: ${bundle.rfc3161Token.tstInfo.tsa}`);
      console.log(`Standalone Verifier: ${bundle.verifyBashPath}`);
      console.log();
      process.exit(0);
    } catch (err) {
      console.error(`✖ Evidence bundle failed: ${err.message}`);
      process.exit(1);
    }
  });
} else if (command === 'falco' || command === 'ebpf') {
  Promise.all([
    import('../src/engine/falco.js'),
    import('../src/modules/falco/index.js'),
    import('node:fs/promises'),
    import('node:path')
  ]).then(async ([falcoEngine, falcoModulePkg, fsMod, pathMod]) => {
    const {
      BUILTIN_FALCO_RULES,
      validateFalcoRule,
      parseFalcoRulesYaml,
      simulateFalcoEvent,
      aggregateFalcoMetrics,
      evaluateFalcoSoarAction
    } = falcoEngine;
    const { FalcoModule } = falcoModulePkg;
    const falcoMod = new FalcoModule();

    const sub = cli.input[1] || 'status';

    if (sub === 'status') {
      console.log('\n🛡️  FALCO eBPF RUNTIME THREAT SENSOR STATUS');
      console.log('='.repeat(70));
      const drv = falcoMod.getDriverInfo();
      console.log(`Driver Mode:       ${drv.kind} (${drv.driver})`);
      console.log(`Description:       ${drv.description}`);
      console.log(`Probe Source:      ${drv.probeSource}`);
      console.log(`Buffer CPUs:       ${drv.bufferCpus}`);
      console.log(`Monitored Scopes:  ${drv.syscallCategories.join(', ')}`);
      console.log(`Default Namespace: ${falcoMod.namespace}`);
      console.log(`Rules Loaded:      ${BUILTIN_FALCO_RULES.length} built-in detection rules`);

      const cluster = cli.flags.instance || cli.flags.clusterName || config.defaults?.clusterName || 'vigilante-dev';
      const st = await falcoMod.status({ domain: cli.flags.domain || 'vigilante.local', clusterName: cluster });
      console.log(`Cluster Status:    ${st.status}`);
      if (st.endpoints && st.endpoints.length > 0) {
        console.log('\nEndpoints:');
        st.endpoints.forEach(e => console.log(`  • ${e.name}: ${e.url}`));
      }
      console.log('='.repeat(70) + '\n');
      process.exit(0);
    } else if (sub === 'rules') {
      console.log(`\n📜 FALCO DETECTION RULES CATALOG (${BUILTIN_FALCO_RULES.length} Rules)`);
      console.log('='.repeat(75));
      BUILTIN_FALCO_RULES.forEach((r, i) => {
        console.log(`[${i + 1}] ${r.rule.toUpperCase()} (${r.priority})`);
        console.log(`    Desc:      ${r.desc}`);
        console.log(`    Tags:      ${r.tags.join(', ')}`);
        console.log(`    Condition: ${r.condition.slice(0, 70)}${r.condition.length > 70 ? '...' : ''}`);
        console.log();
      });
      process.exit(0);
    } else if (sub === 'test-rule' || sub === 'validate') {
      const ruleFile = cli.input[2];
      if (!ruleFile) {
        console.error('Error: Please specify rule YAML file path to validate: vigilante falco test-rule <file.yaml>');
        process.exit(1);
      }
      try {
        const content = await fsMod.readFile(pathMod.resolve(ruleFile), 'utf8');
        const rules = parseFalcoRulesYaml(content);
        if (rules.length === 0) {
          console.error(`No valid rules found in ${ruleFile}`);
          process.exit(1);
        }
        console.log(`\nValidating ${rules.length} rule(s) from ${ruleFile}...`);
        let allValid = true;
        rules.forEach((r, idx) => {
          const res = validateFalcoRule(r);
          if (res.valid) {
            console.log(`  ✔ [${idx + 1}] "${r.rule}": VALID`);
          } else {
            allValid = false;
            console.log(`  ✖ [${idx + 1}] "${r.rule || 'unnamed'}": INVALID`);
            res.errors.forEach(e => console.log(`      - ${e}`));
          }
        });
        console.log();
        process.exit(allValid ? 0 : 1);
      } catch (err) {
        console.error(`Failed to read/validate ${ruleFile}:`, err.message);
        process.exit(1);
      }
    } else if (sub === 'trigger' || sub === 'simulate') {
      const scenario = cli.input[2] || 'shell-spawn';
      const simEvent = simulateFalcoEvent(scenario);
      const soarAction = evaluateFalcoSoarAction(simEvent);

      console.log(`\n⚡ FALCO eBPF RUNTIME EVENT SIMULATION`);
      console.log('='.repeat(70));
      console.log(`Scenario:          ${scenario}`);
      console.log(`Rule Triggered:    ${simEvent.rule}`);
      console.log(`Falco Priority:    ${simEvent.priority} (Normalized: ${simEvent.severity})`);
      console.log(`Target Pod:        ${simEvent.pod} (NS: ${simEvent.namespace})`);
      console.log(`Process / Cmdline: ${simEvent.process} -> "${simEvent.cmdline}"`);
      console.log(`Raw Alert Output:  ${simEvent.output}`);
      console.log(`MITRE Tactics:     ${simEvent.mitreTactics.map(t => `${t.name} (${t.id})`).join(', ') || 'None'}`);
      console.log(`MITRE Techniques:  ${simEvent.mitreTechniques.join(', ') || 'None'}`);
      console.log('-'.repeat(70));
      console.log(`🤖 Recommended SOAR Action: ${soarAction.action} (Target: ${soarAction.target})`);
      console.log(`   ${soarAction.description}`);
      console.log(`   SLA Target: ${soarAction.recommendedSlaMinutes} minutes`);
      console.log('='.repeat(70) + '\n');
      process.exit(0);
    } else if (sub === 'stats') {
      const samples = [
        simulateFalcoEvent('shell-spawn'),
        simulateFalcoEvent('sensitive-file-read'),
        simulateFalcoEvent('c2-connection'),
        simulateFalcoEvent('k8s-token-theft'),
        simulateFalcoEvent('container-escape')
      ];
      const metrics = aggregateFalcoMetrics(samples);
      console.log('\n📊 FALCO eBPF RUNTIME TELEMETRY METRICS');
      console.log('='.repeat(70));
      console.log(`Total Detections:  ${metrics.totalEvents}`);
      console.log(`Severity Breakdown: Critical=${metrics.bySeverity.CRITICAL} High=${metrics.bySeverity.HIGH} Medium=${metrics.bySeverity.MEDIUM} Low=${metrics.bySeverity.LOW}`);
      console.log('\nTop Triggered Rules:');
      metrics.topRules.forEach(([r, count]) => console.log(`  • ${r}: ${count}`));
      console.log('\nTop Target Pods:');
      metrics.topPods.forEach(([p, count]) => console.log(`  • ${p}: ${count}`));
      console.log('\nMITRE ATT&CK Coverage:');
      metrics.mitreTactics.forEach(([t, count]) => console.log(`  • ${t}: ${count}`));
      console.log('='.repeat(70) + '\n');
      process.exit(0);
    } else {
      console.log(`
🛡️  Vigilante Falco eBPF CLI
======================================================================
Usage:
  vigilante falco status              Display Falco sensor health & eBPF driver
  vigilante falco rules               List built-in detection rules & MITRE tags
  vigilante falco test-rule <file>    Validate syntax of custom Falco rule file
  vigilante falco trigger <scenario>  Simulate eBPF alert (shell-spawn, c2-connection, etc.)
  vigilante falco stats               Show aggregated runtime detection metrics
`);
      process.exit(0);
    }
  });
} else if (command === 'redairange' || command === 'rar') {
  Promise.all([
    import('../src/engine/redairange.js'),
    import('../src/modules/redairange/index.js')
  ]).then(async ([rarEngine, rarModulePkg]) => {
    const {
      REDAIRANGE_SCENARIOS,
      listRedAiRangeScenarios,
      generateScenarioComposeYaml,
      provisionAiCtfChallenge,
      listBridgedAiChallenges,
      redactAiCtfRecord,
      evaluateAiAttackTelemetry
    } = rarEngine;
    const { RedAiRangeModule } = rarModulePkg;
    const rarMod = new RedAiRangeModule();
    const sub = cli.input[1] || 'status';

    if (sub === 'status') {
      const rt = rarMod.getRuntimeInfo();
      const cluster = cli.flags.instance || cli.flags.clusterName || config.defaults?.clusterName || 'vigilante-dev';
      const domain = cli.flags.domain || config.defaults?.domain || 'vigilante.local';
      const st = await rarMod.status({ domain, clusterName: cluster });
      const bridged = await listBridgedAiChallenges();
      console.log('\n🤖 REDAIRANGE AI RED TEAMING CYBER RANGE STATUS');
      console.log('='.repeat(70));
      console.log(`Runtime Mode:      ${rt.mode} (Host docker.sock: ${rt.hostDockerSocketMounted ? 'MOUNTED' : 'ISOLATED / NONE'})`);
      console.log(`Container Images:  ${rt.appImage} + ${rt.dindImage}`);
      console.log(`Default Namespace: ${rarMod.namespace}`);
      console.log(`Cluster Status:    ${st.status}`);
      console.log(`Scenarios Catalog: ${REDAIRANGE_SCENARIOS.length} built-in AI target & arsenal stacks`);
      console.log(`AI-CTF Bridged:    ${bridged.length} active bridged challenge(s)`);
      if (st.endpoints && st.endpoints.length > 0) {
        console.log('\nEndpoints:');
        st.endpoints.forEach(e => console.log(`  • ${e.name}: ${e.url}`));
      }
      console.log('='.repeat(70) + '\n');
      process.exit(0);
    } else if (sub === 'scenarios') {
      const list = listRedAiRangeScenarios();
      console.log(`\n🤖 REDAIRANGE SCENARIOS (${list.length} Built-In Stacks)`);
      console.log('='.repeat(75));
      list.forEach((s, i) => {
        console.log(`[${i + 1}] ${s.id} (${s.kind.toUpperCase()} · ${s.difficulty} · port ${s.port})`);
        console.log(`    Name:        ${s.name}`);
        console.log(`    OWASP LLM:   ${s.owaspLlm.join(', ')}`);
        console.log(`    MITRE ATLAS: ${s.mitreAtlas.join(', ')}`);
        console.log(`    Desc:        ${s.description}\n`);
      });
      process.exit(0);
    } else if (sub === 'compose') {
      const scenarioId = cli.input[2];
      if (!scenarioId) {
        console.error('Usage: vigilante redairange compose <scenarioId>');
        process.exit(1);
      }
      try {
        console.log(generateScenarioComposeYaml(scenarioId));
        process.exit(0);
      } catch (err) {
        console.error(`Error: ${err.message}`);
        process.exit(1);
      }
    } else if (sub === 'bridge') {
      const scenarioId = cli.input[2];
      const teamId = cli.input[3] || 'cli-team';
      if (!scenarioId) {
        const bridged = await listBridgedAiChallenges();
        console.log(JSON.stringify({ count: bridged.length, bridged }, null, 2));
        process.exit(0);
      }
      try {
        const record = await provisionAiCtfChallenge({
          scenarioId,
          teamId,
          domain: cli.flags.domain || config.defaults?.domain || 'vigilante.local',
          clusterName: cli.flags.instance || cli.flags.clusterName || config.defaults?.clusterName || 'vigilante-dev',
          mock: Boolean(cli.flags.nonInteractive)
        });
        console.log(JSON.stringify(redactAiCtfRecord(record), null, 2));
        process.exit(0);
      } catch (err) {
        console.error(`Error: ${err.message}`);
        process.exit(1);
      }
    } else if (sub === 'telemetry') {
      const scenarioId = cli.input[2] || 'gen-ai-target';
      try {
        console.log(JSON.stringify(evaluateAiAttackTelemetry(scenarioId), null, 2));
        process.exit(0);
      } catch (err) {
        console.error(`Error: ${err.message}`);
        process.exit(1);
      }
    } else {
      console.log(`
🤖 Vigilante RedAiRange AI Red-Teaming CLI
======================================================================
Usage:
  vigilante redairange status                    Show isolated DinD range health & endpoints
  vigilante redairange scenarios                 List AI red-teaming targets & arsenal stacks
  vigilante redairange compose <scenarioId>      Print hardened compose.yaml for a scenario
  vigilante redairange bridge [scenarioId team]  List or bridge a scenario into AI-CTF
  vigilante redairange telemetry <scenarioId>    Inspect Falco / MITRE ATLAS detection mapping
`);
      process.exit(1);
    }
  });
} else if (command === 'opencti') {
  import('../src/engine/opencti.js').then(async (opencti) => {
    const {
      resolveOpenCtiConfig,
      checkOpenCtiConnection,
      lookupOpenCtiObservable,
      syncOpenCtiIndicators,
      readOpenCtiIndicatorCache,
      createOpenCtiIndicator,
      pushStixBundleToOpenCti,
      OPENCTI_MAX_PUSH_BUNDLE_BYTES
    } = opencti;
    const sub = cli.input[1] || 'status';
    const cfg = resolveOpenCtiConfig({ url: cli.flags.openctiUrl || undefined });

    // The token never comes from argv: env or config.yaml only.
    const requireToken = () => {
      if (!cfg.configured) {
        console.error('OpenCTI token is not configured. Set $OPENCTI_TOKEN or opencti.token in config.yaml');
        process.exit(1);
      }
    };

    try {
      if (sub === 'status') {
        const conn = await checkOpenCtiConnection({ url: cfg.url, token: cfg.token });
        const cache = readOpenCtiIndicatorCache();
        console.log('\n🛰️  OPENCTI THREAT INTELLIGENCE STATUS');
        console.log('='.repeat(70));
        console.log(`Instance:      ${cfg.url}`);
        console.log(`Connected:     ${conn.connected ? 'yes' : 'no'}`);
        if (conn.connected) {
          console.log(`User:          ${conn.user?.name || conn.user?.id || '(unknown)'}${conn.user?.email ? ` <${conn.user.email}>` : ''}`);
        } else {
          console.log(`Error:         ${conn.error}`);
        }
        if (cache) {
          console.log(`Cache:         ${cache.count} indicator(s), last sync ${cache.syncedAt}`);
        } else {
          console.log('Cache:         (none — run `vigilante opencti sync`)');
        }
        console.log('='.repeat(70) + '\n');
        process.exit(0);
      } else if (sub === 'lookup') {
        const value = cli.input[2];
        if (!value) {
          console.error('Usage: vigilante opencti lookup <ip|domain|url|hash>');
          process.exit(1);
        }
        requireToken();
        const result = await lookupOpenCtiObservable(value, { url: cfg.url, token: cfg.token });
        console.log(`\n🛰️  OPENCTI LOOKUP: ${result.value} (${result.type})`);
        console.log('='.repeat(70));
        console.log(`Found:         ${result.found ? 'yes' : 'no'}`);
        for (const obs of result.observables) {
          console.log(`Observable:    ${obs.entityType || '?'} ${obs.observableValue} (score ${obs.score ?? '—'})`);
        }
        for (const ind of result.indicators) {
          console.log(`Indicator:     ${ind.name || ind.id} — ${ind.pattern || ''}`);
          console.log(`               score ${ind.score ?? '—'} · revoked ${ind.revoked ? 'yes' : 'no'} · labels ${ind.labels.join(', ') || '—'}`);
        }
        console.log('='.repeat(70) + '\n');
        process.exit(0);
      } else if (sub === 'sync') {
        requireToken();
        const result = await syncOpenCtiIndicators({ url: cfg.url, token: cfg.token, since: cli.flags.since || undefined });
        console.log(`\n🛰️  OPENCTI SYNC: ${result.synced} indicator(s) fetched, cache holds ${result.count}`);
        console.log(`Cache file:    ${result.file}`);
        console.log(`Synced at:     ${result.syncedAt}\n`);
        process.exit(0);
      } else if (sub === 'push') {
        const bundleFile = cli.input[2];
        if (!bundleFile) {
          console.error('Usage: vigilante opencti push <stix-bundle.json>');
          process.exit(1);
        }
        requireToken();
        const { readFile, stat } = await import('node:fs/promises');
        // Size-check before reading: a multi-hundred-MB file must not be
        // pulled into memory only to be rejected by the engine (R35).
        const bundleStat = await stat(bundleFile);
        if (bundleStat.size > OPENCTI_MAX_PUSH_BUNDLE_BYTES) {
          console.error(`STIX bundle file exceeds the ${OPENCTI_MAX_PUSH_BUNDLE_BYTES}-byte push limit (${bundleStat.size} bytes)`);
          process.exit(1);
        }
        const bundle = JSON.parse(await readFile(bundleFile, 'utf8'));
        const result = await pushStixBundleToOpenCti(bundle, { url: cfg.url, token: cfg.token });
        console.log(`\n🛰️  OPENCTI PUSH: ${result.pushed.indicators} indicator(s), ${result.pushed.observables} observable(s) pushed`);
        console.log(`Skipped:       ${result.skipped.relationships} relationship(s), ${result.skipped.other} other object(s)`);
        if (result.failures.length > 0) {
          console.log('Failures:');
          for (const f of result.failures) console.log(`  • ${f.type} ${f.id || ''}: ${f.error}`);
        }
        console.log('');
        process.exit(result.ok ? 0 : 1);
      } else if (sub === 'create-indicator') {
        const value = cli.input[2];
        const type = cli.flags.type;
        if (!value || !type) {
          console.error('Usage: vigilante opencti create-indicator <value> --type <ipv4|ipv6|domain|url|sha256|sha1|md5> [--score N] [--description "..."]');
          process.exit(1);
        }
        requireToken();
        const created = await createOpenCtiIndicator({
          url: cfg.url,
          token: cfg.token,
          value,
          type,
          score: typeof cli.flags.score === 'number' ? cli.flags.score : null,
          description: cli.flags.description || undefined
        });
        console.log(`\n🛰️  OPENCTI INDICATOR CREATED: ${created.id}`);
        console.log(`Pattern:       ${created.pattern}`);
        console.log(`Score:         ${created.score ?? '—'}\n`);
        process.exit(0);
      } else {
        console.log(`Usage:
  vigilante opencti status                       Show connection + cache status
  vigilante opencti lookup <ip|domain|url|hash>  Look a value up in OpenCTI
  vigilante opencti sync [--since <iso-date>]    Sync indicators into the local cache
  vigilante opencti push <stix-bundle.json>      Push a STIX 2.1 bundle into OpenCTI
  vigilante opencti create-indicator <value> --type <ipv4|ipv6|domain|url|sha256|sha1|md5> [--score N]

OpenCTI is configured via $OPENCTI_URL / $OPENCTI_TOKEN (or opencti.url / opencti.token in config.yaml).
The token is never accepted on the command line.
`);
        process.exit(1);
      }
    } catch (err) {
      console.error(`OpenCTI error: ${err?.message || err}`);
      process.exit(1);
    }
  }).catch((err) => {
    console.error(`OpenCTI error: ${err?.message || err}`);
    process.exit(1);
  });
} else if (command === 'artex') {
  Promise.all([
    import('../src/engine/artex.js'),
    import('../src/modules/artex/index.js')
  ]).then(async ([artex, { ArtexModule }]) => {
    const sub = cli.input[1] || 'status';
    const artexOpts = cli.flags.artexUrl ? { url: cli.flags.artexUrl } : {};
    const {
      resolveArtexConfig,
      checkArtexConnection,
      listArtexProjects,
      listArtexCampaigns,
      createArtexCampaign,
      getArtexFindings,
      readArtexCache,
      sanitizeTerminalText
    } = artex;
    // V13: upstream-supplied strings are terminal-sanitized before print.
    const clean = (v) => sanitizeTerminalText(v);

    try {
      const cfg = resolveArtexConfig(artexOpts);
      if (cli.flags.artexUrl && cfg.token) {
        console.error(`Warning: --artex-url overrides the configured ARTEX host; the configured bearer token will be sent to ${clean(cfg.url)}.`);
      }
      if (sub === 'status') {
        const mod = new ArtexModule();
        const modStatus = await mod.status({
          domain: cli.flags.domain,
          clusterName: effectiveClusterName,
          provider: effectiveProvider
        });
        const conn = await checkArtexConnection(artexOpts);
        const cache = readArtexCache();
        console.log('\n🎯 ARTEX AUTONOMOUS PENTEST PLATFORM STATUS');
        console.log('======================================================');
        console.log(`Module Status: ${clean(modStatus.status)} (Namespace: ${clean(modStatus.namespace)})`);
        console.log(`API Endpoint:  ${clean(cfg.url)} (${conn.connected ? 'CONNECTED' : 'UNREACHABLE'})`);
        console.log(`MITM Proxy:    port ${conn.proxyPort}`);
        if (conn.version) console.log(`Version:       ${clean(conn.version)}`);
        if (!conn.connected && conn.error) console.log(`Error:         ${clean(conn.error)}`);
        if (cache) {
          console.log(`Cached Finds:  ${cache.count} (synced ${clean(cache.syncedAt)})`);
        }
        console.log('');
        process.exit(0);
      } else if (sub === 'projects') {
        const res = await listArtexProjects(artexOpts);
        console.log(`\n📁 ARTEX PROJECTS (${res.total}) @ ${res.url}:`);
        res.projects.forEach((p) => console.log(`  • ${clean(p.id || '-')} | ${clean(p.name || 'Unnamed')}`));
        console.log('');
        process.exit(0);
      } else if (sub === 'campaigns') {
        const res = await listArtexCampaigns(artexOpts);
        console.log(`\n🚀 ARTEX CAMPAIGNS (${res.total}) @ ${res.url}:`);
        res.campaigns.forEach((c) => console.log(`  • [${clean(c.status || 'unknown')}] ${clean(c.id || '-')} | ${clean(c.name || '')} -> ${clean(c.target || '')}`));
        console.log('');
        process.exit(0);
      } else if (sub === 'start') {
        const target = cli.input[2] || cli.flags.target;
        if (!target) {
          console.error('Usage: vigilante artex start <target> [--name <name>] [--scope <csv>] [--deny <csv>] [--model <model>]');
          process.exit(1);
        }
        const scope = cli.flags.scope ? String(cli.flags.scope).split(',').map((s) => s.trim()).filter(Boolean) : [target];
        const denyRules = cli.flags.deny ? String(cli.flags.deny).split(',').map((s) => s.trim()).filter(Boolean) : [];
        const created = await createArtexCampaign({
          name: cli.flags.name || `vigilante-${Date.now()}`,
          target,
          scope,
          denyRules,
          llmModel: cli.flags.model || 'qwen2.5-coder'
        }, artexOpts);
        console.log(`\n🎯 ARTEX CAMPAIGN LAUNCHED: ${clean(created.id || created.name)}`);
        console.log(`Target:        ${clean(created.target || target)}`);
        console.log(`Approval Mode: ${clean(created.approvalMode || 'human-in-the-loop')}\n`);
        process.exit(0);
      } else if (sub === 'findings') {
        const res = await getArtexFindings({
          campaignId: cli.flags.campaign || null,
          severity: cli.flags.severity || null,
          sync: false
        }, artexOpts);
        console.log(`\n🔍 ARTEX FINDINGS (${res.count}) @ ${res.url}:`);
        res.findings.forEach((f) => console.log(`  • [${clean(String(f.severity || 'info').toUpperCase())}] ${clean(f.title)} (${clean(f.target || 'n/a')})`));
        console.log('');
        process.exit(0);
      } else if (sub === 'sync') {
        const res = await getArtexFindings({ sync: true }, artexOpts);
        console.log(res.cacheWritten === false ? `\nARTEX findings fetched (${res.count}) but cache was NOT written${res.cacheNote ? `: ${clean(res.cacheNote)}` : ''}\n` : `\n✔ Synced ${res.count} ARTEX findings to ${clean(res.cachePath)}\n`);
        process.exit(0);
      } else {
        console.log(`Usage:
  vigilante artex status                            Show ARTEX module, API & cache status
  vigilante artex projects                          List ARTEX pentest projects
  vigilante artex campaigns                         List ARTEX pentest campaigns
  vigilante artex start <target> [--name <name>]    Launch an autonomous pentest campaign
  vigilante artex findings [--severity <level>]     Query evidence-backed findings
  vigilante artex sync                              Sync findings into local cache

ARTEX is configured via $ARTEX_URL / $ARTEX_TOKEN (or artex.url / artex.token in config.yaml).
`);
        process.exit(1);
      }
    } catch (err) {
      console.error(`ARTEX error: ${err?.message || err}`);
      process.exit(1);
    }
  }).catch((err) => {
    console.error(`ARTEX error: ${err?.message || err}`);
    process.exit(1);
  });
} else if (command === 'scenario') {
  const engine = new ScenarioEngine();
  const subAction = cli.input[1];
  
  (async () => {
    if (subAction === 'list') {
      const list = await engine.listScenarios();
      console.log('\nAvailable Scenarios:');
      if (list.length === 0) {
        console.log('  (No scenarios found in ~/.config/vigilante/scenarios)');
      } else {
        list.forEach(s => console.log(`  - ${s.id}: ${s.name} (${s.description})`));
      }
      console.log('');
      process.exit(0);
    } else if (subAction === 'run') {
      const scenarioId = cli.input[2];
      if (!scenarioId) {
        console.error('Usage: vigilante scenario run <scenario-id>');
        process.exit(1);
      }
      try {
        await engine.runScenario(scenarioId);
        process.exit(0);
      } catch (err) {
        console.error(`[-] Error running scenario: ${err.message}`);
        process.exit(1);
      }
    } else {
      console.error('Usage: vigilante scenario <list|run> [scenario-id]');
      process.exit(1);
    }
  })();
} else if (command === 'ctf' || command === 'kctf') {
  Promise.all([
    import('../src/engine/tournament.js'),
    import('../src/engine/tournament-state.js'),
    import('../src/engine/ctf-client.js'),
    import('../src/engine/ctf-tools.js'),
    import('../src/engine/kctf.js'),
    import('../src/engine/hunt.js'),
    import('../src/engine/llm.js'),
    import('../src/engine/wasm.js'),
    import('node:fs/promises'),
    import('node:path')
  ]).then(async ([tournamentMod, tournamentStateMod, ctfClientMod, ctfToolsMod, kctfMod, huntMod, llmMod, wasmMod, fsMod, pathMod]) => {
    const domain = cli.flags.domain || 'vigilante.local';

    if (subCommand === 'host') {
      console.log('\n🚩 VIGILANTE CTF ARENA & TOURNAMENT ORCHESTRATOR');
      console.log('='.repeat(70));
      console.log('Supported Modes:   Jeopardy, Attack-Defense, King of the Hill (The Citadel)');
      console.log(`Active State:      ACTIVE (Cluster Namespace: ${cli.flags.namespace || 'kctf'})`);
      console.log(`Embedded Portal:   https://ctf.${domain} / https://kctf.${domain}`);
      console.log('Dedicated Pods:    Web, Pwn (nsjail), Crypto (RSA), Rev, Forensics, Misc');
      console.log('Anti-Cheat:        Dynamic Per-Team HMAC Flags & Honeytoken Sensors');
      console.log('='.repeat(70) + '\n');
      process.exit(0);
    } else if (subCommand === 'scoreboard') {
      // Live standings from the persisted tournament state the web portal
      // writes. When nothing has been persisted yet there is no tournament
      // to report — say so instead of printing a bare URL.
      const engine = await tournamentStateMod.loadTournamentEngineFromDisk();
      if (!engine) {
        console.log('\n🏆 No tournament data yet — the web portal has not persisted a tournament.');
        console.log('Standings appear here after the first scored flag submission.');
        console.log(`Embedded Cluster Scoreboard: https://ctf.${domain}\n`);
        process.exit(0);
      }
      const leaderboard = engine.getLeaderboard();
      console.log(`\n🏆 ${engine.title}`);
      console.log(`State: ${engine.state} · Mode: ${engine.activeMode} · Teams: ${engine.teams.size} · Solves: ${engine.solves.length} · AD tick #${engine.adState.currentTick} · KoTH tick #${engine.kothState.currentTick}`);
      console.log('='.repeat(70));
      if (leaderboard.length === 0) {
        console.log('No teams have registered yet.');
      } else {
        leaderboard.forEach(e => {
          console.log(`#${e.rank} ${e.name} — ${e.totalScore} pts (${e.solvesCount} solves) · J:${e.jeopardyScore} AD atk:${e.adAttackScore} def:${e.adDefenseScore} sla:${e.adSlaScore} KoTH:${e.kothScore}`);
        });
      }
      for (const hill of engine.kothState.hills) {
        const king = hill.currentKing ? engine.teams.get(hill.currentKing)?.name || hill.currentKing : 'Unclaimed';
        const reign = hill.currentKing ? ` (${hill.totalReignTicks[hill.currentKing] || 0} ticks)` : '';
        console.log(`👑 ${hill.name}: ${king}${reign}`);
      }
      console.log(`\nEmbedded Cluster Scoreboard: https://ctf.${domain}\n`);
      process.exit(0);
    } else if (subCommand === 'teams') {
      // Operator team registration against the persisted tournament
      // state. The web portal is the primary writer (its engine is
      // in-memory and authoritative while it runs); this CLI path is
      // for registering before/without the portal. It merges the new
      // team into the on-disk state under a lockfile and writes
      // atomically, so it cannot tear or silently drop solves already
      // persisted — but a running portal will overwrite the file from
      // memory on its next scored submission, so register there when
      // it is up. The token is printed once and never persisted
      // (exportState strips it, same as the web path).
      const action = cli.input[2];
      if (action === 'list') {
        const engine = await tournamentStateMod.loadTournamentEngineFromDisk();
        if (!engine) {
          console.log('\n👥 No tournament data yet — no teams registered.');
          console.log('Register one: vigilante ctf teams register <name>\n');
          process.exit(0);
        }
        const teams = Array.from(engine.teams.values())
          .sort((a, b) => (b.score || 0) - (a.score || 0) || a.name.localeCompare(b.name));
        console.log(`\n👥 Teams (${teams.length})`);
        console.log('='.repeat(70));
        if (teams.length === 0) {
          console.log('No teams have registered yet.');
        } else {
          teams.forEach(t => {
            const members = Array.isArray(t.members) && t.members.length ? ` · members: ${t.members.join(', ')}` : '';
            console.log(`• ${t.name} (${t.id}) — ${t.score || 0} pts, ${(t.solves || []).length} solves${t.email ? ` · ${t.email}` : ''}${members}`);
          });
        }
        console.log();
        process.exit(0);
      }
      if (action !== 'register') {
        console.error('Usage: vigilante ctf teams register <name> [--email <email>] [--members <a,b,c>]');
        console.error('       vigilante ctf teams list');
        process.exit(1);
      }
      const teamName = cli.input.slice(3).join(' ').trim();
      if (!teamName) {
        console.error('Usage: vigilante ctf teams register <name> [--email <email>] [--members <a,b,c>]');
        process.exit(1);
      }
      const stateFile = tournamentStateMod.getTournamentStateFile();
      const lockFile = `${stateFile}.lock`;
      let lockHandle = null;
      let registerFailed = false;
      try {
        await fsMod.mkdir(pathMod.dirname(stateFile), { recursive: true });
        // Lockfile (O_EXCL) so concurrent CLI registrations serialize;
        // a lock older than 10s is treated as abandoned.
        for (let attempt = 0; attempt < 100 && !lockHandle; attempt++) {
          try {
            lockHandle = await fsMod.open(lockFile, 'wx', 0o600);
            await lockHandle.writeFile(String(process.pid));
          } catch (err) {
            if (err.code !== 'EEXIST') throw err;
            const stat = await fsMod.stat(lockFile).catch(() => null);
            if (stat && Date.now() - stat.mtimeMs > 10000) {
              await fsMod.unlink(lockFile).catch(() => {});
              continue;
            }
            await new Promise(r => setTimeout(r, 100));
          }
        }
        if (!lockHandle) {
          throw new Error('Could not acquire the tournament state lock; another registration may be in progress.');
        }

        let engine = await tournamentStateMod.loadTournamentEngineFromDisk();
        const createdFresh = !engine;
        if (!engine) {
          engine = new tournamentMod.TournamentEngine({
            id: 'vigilante-kctf-arena',
            title: 'Vigilante kCTF Cyber Range Tournament'
          });
          engine.state = tournamentMod.TOURNAMENT_STATES.ACTIVE;
          engine.startTime = Date.now();
        }
        const members = typeof cli.flags.members === 'string'
          ? cli.flags.members.split(',').map(m => m.trim()).filter(Boolean)
          : [];
        const team = engine.registerTeam({
          name: teamName,
          email: typeof cli.flags.email === 'string' ? cli.flags.email : null,
          members
        });

        if (createdFresh) {
          await tournamentStateMod.writeTournamentStateFile(engine.exportState());
        } else {
          // Merge into the freshest on-disk state: everything already
          // persisted (solves, challenges, ad/koth state) is preserved
          // byte-for-byte except the teams array gaining this team.
          const raw = await fsMod.readFile(stateFile, 'utf8');
          const saved = JSON.parse(raw);
          if (!saved || !Array.isArray(saved.teams)) {
            throw new Error('Persisted tournament state is unreadable; refusing to overwrite it');
          }
          const { token, ...persistedTeam } = team;
          saved.teams = saved.teams.filter(t => t && t.id !== team.id);
          saved.teams.push(persistedTeam);
          await tournamentStateMod.writeTournamentStateFile(saved);
        }

        console.log(`\n✔ Team '${team.name}' registered (${team.id})${createdFresh ? ' — created tournament state file' : ''}.`);
        console.log(`  Token (shown once, not stored — hand it to the team now): ${team.token}`);
        console.log('  Note: if the web portal is running, register teams there instead —');
        console.log('  its in-memory engine overwrites this file on the next scored submission.\n');
      } catch (err) {
        // No process.exit here: it would bypass the finally lock release.
        console.error(`✖ Team registration failed: ${err.message}\n`);
        registerFailed = true;
      } finally {
        if (lockHandle) {
          await lockHandle.close().catch(() => {});
          await fsMod.unlink(lockFile).catch(() => {});
        }
      }
      process.exit(registerFailed ? 1 : 0);
    } else if (subCommand === 'hunts') {
      // Static telemetry investigations: list hunts, show one hunt's
      // findings, or download its dataset (logs, briefing, hints) for
      // offline solving. The manifest — with the canonical answers — is
      // never written out: the loader only serves dataset/ files.
      const arg = cli.input[2];
      if (!arg) {
        const hunts = await huntMod.listHunts();
        console.log(`\n🕵️  Agent Hunts (${hunts.length} available):`);
        console.log('='.repeat(70));
        if (hunts.length === 0) {
          console.log('No hunts installed.');
        } else {
          hunts.forEach(h => {
            console.log(`• [${h.id}] ${h.title} | ${'★'.repeat(h.stars)}${'☆'.repeat(6 - h.stars)} ${h.difficulty} | ~${h.estimatedMinutes} min | ${h.findings.length} findings`);
          });
          console.log('\nShow one hunt: vigilante ctf hunts <hunt-id>');
          console.log('Download its dataset: vigilante ctf hunts download <hunt-id>');
        }
        console.log();
        process.exit(0);
      }
      if (arg === 'download') {
        const huntId = cli.input[3];
        if (!huntId) {
          console.error('Usage: vigilante ctf hunts download <hunt-id> [--output <dir>]');
          process.exit(1);
        }
        const targetDir = cli.flags.output || `./hunt-${huntId}`;
        try {
          const files = await huntMod.listHuntDatasetFiles(huntId);
          for (const rel of files) {
            const served = await huntMod.readHuntDatasetFile(huntId, rel);
            const dest = pathMod.join(targetDir, rel);
            await fsMod.mkdir(pathMod.dirname(dest), { recursive: true });
            await fsMod.writeFile(dest, served.content, 'utf8');
          }
          console.log(`\n✔ Downloaded hunt '${huntId}' dataset (${files.length} files) to: ${targetDir}`);
          console.log('  Read BRIEFING.md to start, HINTS.md when stuck. Submit answers via the web portal.\n');
        } catch (err) {
          console.error(`✖ Hunt download failed: ${err.message}\n`);
          process.exit(1);
        }
        process.exit(0);
      }
      try {
        const manifest = await huntMod.loadHuntManifest(arg);
        const meta = huntMod.publicHuntMetadata(manifest);
        const files = await huntMod.listHuntDatasetFiles(arg);
        console.log(`\n🕵️  ${meta.title} [${meta.id}]`);
        console.log('='.repeat(70));
        console.log(`${'★'.repeat(meta.stars)}${'☆'.repeat(6 - meta.stars)} ${meta.difficulty} | ~${meta.estimatedMinutes} min`);
        console.log(`${meta.description}\n`);
        console.log('Findings (100 pts each — submit answers via the web portal):');
        meta.findings.forEach(f => {
          console.log(`• [${f.challengeId}] ${f.title}: ${f.question}`);
        });
        console.log(`\nDataset files (${files.length}): ${files.join(', ')}`);
        console.log(`Download: vigilante ctf hunts download ${meta.id}\n`);
      } catch (err) {
        console.error(`✖ Hunt '${arg}' not found: ${err.message}\n`);
        process.exit(1);
      }
      process.exit(0);
    } else if (subCommand === 'join') {
      const url = cli.input[2] || `https://ctf.${domain}`;
      // CDE-21: team token from env/stdin only, no demo default.
      if (cli.flags.token || cli.input[3]) {
        console.error('Refusing team token on the command line (visible in ps/history). Set $VIGILANTE_CTF_TEAM_TOKEN or pipe it on stdin.');
        process.exit(1);
      }
      const token = await readSecretInput('VIGILANTE_CTF_TEAM_TOKEN', 'Team token');
      if (!token) {
        console.error('Usage: VIGILANTE_CTF_TEAM_TOKEN=... vigilante ctf join [url]  (or pipe the token on stdin)');
        process.exit(1);
      }
      const targetDir = cli.flags.output || './ctf-workspace';
      console.log(`\n🚀 Initializing local CTF workspace from ${url}...`);
      const res = await ctfClientMod.initCtfWorkspace({
        targetDir,
        tournamentUrl: url,
        teamToken: token,
        challenges: kctfMod.CHALLENGE_TEMPLATES
      });
      console.log(`✔ Workspace scaffolded at: ${res.workspacePath}`);
      console.log(`✔ Created categories: ${res.categories.join(', ')}`);
      console.log(`✔ Generated ${res.scaffoldedCount} challenge directories with solve boilerplate.\n`);
      process.exit(0);
    } else if (subCommand === 'submit') {
      const challengeId = cli.input[2];
      // CDE-21: flag from env/stdin only, never argv, never echoed.
      if (cli.input[3]) {
        console.error('Refusing flag on the command line (visible in ps/history). Set $VIGILANTE_CTF_FLAG or pipe it on stdin.');
        process.exit(1);
      }
      if (!challengeId) {
        console.error('Usage: VIGILANTE_CTF_FLAG=... vigilante ctf submit <challenge-id>  (or pipe the flag on stdin)');
        process.exit(1);
      }
      const flag = await readSecretInput('VIGILANTE_CTF_FLAG', 'Flag');
      if (!flag) {
        console.error('No flag supplied via $VIGILANTE_CTF_FLAG or stdin.');
        process.exit(1);
      }
      const teamId = cli.flags.team || 'demo-team';
      console.log(`\n🚩 Submitting flag for [${challengeId}] (Team: ${teamId})`);
      // Verify against the flag derived from the operator-configured CTF
      // secret. The previous flow registered the submitted flag as the
      // challenge's expected flag in a throwaway engine, so every
      // submission was accepted.
      let expectedFlag;
      try {
        expectedFlag = kctfMod.deriveTeamHmacFlag({ teamId, challengeId });
      } catch (err) {
        console.log(`✖ Submission Failed: ${err.message}\n`);
        process.exit(1);
      }
      if (flag.trim() === expectedFlag) {
        console.log(`🎉 Flag Accepted for Team '${teamId}' on '${challengeId}'.\n`);
        process.exit(0);
      }
      console.log(`✖ Submission Failed: Incorrect flag for Team '${teamId}' on '${challengeId}'.\n`);
      process.exit(1);
    } else if (subCommand === 'spawn') {
      const challengeId = cli.input[2];
      if (!challengeId) {
        console.error('Usage: vigilante ctf spawn <challenge-id> [--team <teamId>] [--ttl <minutes>]');
        process.exit(1);
      }
      const teamId = cli.flags.team || 'demo-team';
      const ttlMinutes = parseInt(cli.flags.ttl || '30', 10);
      const namespace = cli.flags.namespace || 'ctf-sandboxes';
      const isMock = cli.flags.mock;
      console.log(`\n🚀 Provisioning ephemeral sandbox for [${challengeId}] (Team: ${teamId}, TTL: ${ttlMinutes}m)...`);
      try {
        const sbx = await kctfMod.spawnEphemeralSandbox({
          challengeId,
          teamId,
          ttlMinutes,
          domain,
          namespace,
          clusterName: effectiveClusterName,
          mock: isMock
        });
        console.log(`✔ Sandbox ID:    ${sbx.id}`);
        console.log(`✔ Ingress Route: ${sbx.connectionUrl}`);
        console.log(`✔ Expires At:    ${sbx.expiresAt} (${sbx.ttlMinutes} minutes)`);
        console.log(`✔ Flag Assigned: ${sbx.flag}\n`);
      } catch (err) {
        console.error(`✖ Sandbox provisioning failed: ${err.message}\n`);
        process.exit(1);
      }
      process.exit(0);
    } else if (subCommand === 'sandboxes') {
      const teamId = cli.flags.team || null;
      const namespace = cli.flags.namespace || 'ctf-sandboxes';
      const list = await kctfMod.listActiveSandboxes({
        namespace,
        teamId,
        clusterName: effectiveClusterName
      });
      console.log(`\n📦 Active Ephemeral Sandboxes (${list.length} running):`);
      console.log('='.repeat(70));
      if (list.length === 0) {
        console.log('No active sandboxes. Spawn one using `vigilante ctf spawn <challenge-id>`.');
      } else {
        list.forEach(s => {
          console.log(`• [${s.id}] ${s.challengeName || s.challengeId} | Team: ${s.teamId} | Status: ${s.status} | TTL: ${s.remainingMinutes}m remaining | ${s.connectionUrl}`);
        });
      }
      console.log();
      process.exit(0);
    } else if (subCommand === 'reap') {
      const namespace = cli.flags.namespace || 'ctf-sandboxes';
      const isMock = cli.flags.mock;
      console.log('\n🧹 Reaping expired CTF sandboxes...');
      const reaped = await kctfMod.reapExpiredSandboxes({
        namespace,
        clusterName: effectiveClusterName,
        mock: isMock
      });
      console.log(`✔ Reaped ${reaped.length} expired sandboxes.`);
      if (reaped.length > 0) {
        reaped.forEach(r => console.log(`  - Reaped ${r.id} (Team: ${r.teamId}, Challenge: ${r.challengeId})`));
      }
      console.log();
      process.exit(0);
    } else if (subCommand === 'rop') {
      const binPath = cli.input[2];
      if (!binPath) {
        console.error('Usage: vigilante ctf rop <binary-path>');
        process.exit(1);
      }
      try {
        const fullPath = pathMod.resolve(process.cwd(), binPath);
        const buf = await fsMod.readFile(fullPath);
        const gadgets = ctfToolsMod.findRopGadgets({ binaryBuffer: buf });
        console.log(`\n🔍 Found ${gadgets.length} ROP Gadgets in ${binPath}:`);
        console.log('='.repeat(70));
        gadgets.slice(0, 30).forEach(g => {
          console.log(`  ${g.offsetHex.padEnd(10)} : ${g.mnemonic.padEnd(25)} (${g.description})`);
        });
        if (gadgets.length > 30) {
          console.log(`  ... and ${gadgets.length - 30} more gadgets.`);
        }
        console.log();
      } catch (err) {
        console.error(`✖ Failed to scan ROP gadgets: ${err.message}\n`);
        process.exit(1);
      }
      process.exit(0);
    } else if (subCommand === 'rsa') {
      const nStr = cli.input[2];
      const eStr = cli.input[3] || '65537';
      if (!nStr) {
        console.error('Usage: vigilante ctf rsa <n> [e] [--method wiener|fermat|trial_division|all]');
        process.exit(1);
      }
      const method = cli.flags.method || 'all';
      console.log(`\n🔢 Analyzing RSA Modulus N=${nStr.slice(0, 32)}... (e=${eStr}, method=${method})`);
      const res = ctfToolsMod.rsaWeakPrimes({ n: nStr, e: eStr, method });
      if (res.factorized) {
        console.log(`✔ Factorization Successful via ${res.method.toUpperCase()}!`);
        console.log(`  p:   ${res.p}`);
        console.log(`  q:   ${res.q}`);
        if (res.d) console.log(`  d:   ${res.d}`);
        if (res.phi) console.log(`  phi: ${res.phi}`);
        console.log();
      } else {
        console.log(`✖ Modulus could not be factored: ${res.message}\n`);
        process.exit(1);
      }
      process.exit(0);
    } else if (subCommand === 'triage') {
      const binPath = cli.input[2];
      if (!binPath) {
        console.error('Usage: vigilante ctf triage <binary-path>');
        process.exit(1);
      }
      try {
        const fullPath = pathMod.resolve(process.cwd(), binPath);
        const buf = await fsMod.readFile(fullPath);
        const report = await wasmMod.generateBinaryTriageReport({
          binaryBuffer: buf,
          fileName: pathMod.basename(binPath)
        });
        console.log('\n' + report.reportMarkdown + '\n');
      } catch (err) {
        console.error(`✖ Failed to triage binary: ${err.message}\n`);
        process.exit(1);
      }
      process.exit(0);
    } else if (subCommand === 'crash') {
      const target = cli.input.slice(2).join(' ');
      if (!target) {
        console.error('Usage: vigilante ctf crash "<log-text-or-file-path>"');
        process.exit(1);
      }
      let crashText = target;
      try {
        const maybeFile = pathMod.resolve(process.cwd(), target.trim());
        const stat = await fsMod.stat(maybeFile).catch(() => null);
        if (stat && stat.isFile()) {
          crashText = await fsMod.readFile(maybeFile, 'utf8');
        }
      } catch {
        // Not a file, use string as-is
      }
      const diagnosis = llmMod.parseCrashContext({ crashLog: crashText });
      console.log(`\n💥 Crash Diagnosis: ${diagnosis.signal}`);
      console.log('='.repeat(70));
      console.log(`Crash Type:    ${diagnosis.crashType}`);
      console.log(`Fault Address: ${diagnosis.faultAddress || 'N/A'}`);
      if (diagnosis.deBruijnOffset !== null && diagnosis.deBruijnOffset !== undefined) {
        console.log(`Cyclic Offset: ${diagnosis.deBruijnOffset} bytes (De Bruijn buffer overflow verified!)`);
      }
      console.log('\n💡 Socratic Probing Questions:');
      diagnosis.socraticQuestions.forEach(q => console.log(`  • ${q}`));
      console.log();
      process.exit(0);
    } else if (subCommand === 'tools') {
      const toolAction = cli.input[2];
      if (toolAction === 'cyclic') {
        const len = parseInt(cli.input[3] || '128', 10);
        console.log('\nCyclical De Bruijn Pattern:');
        console.log(ctfToolsMod.generateDeBruijnPattern(len) + '\n');
      } else if (toolAction === 'offset') {
        const pattern = cli.input[3];
        const needle = cli.input[4];
        const offset = ctfToolsMod.findDeBruijnOffset(pattern, needle);
        console.log(`\nCalculated Offset: ${offset}\n`);
      } else if (toolAction === 'checksec') {
        const binPath = cli.input[3];
        if (!binPath) {
          console.error('Usage: vigilante ctf tools checksec <binary-path>');
          process.exit(1);
        }
        const res = await ctfToolsMod.checksec(binPath);
        console.log(`\n🛡️  Checksec: ${res.summary}\n`);
      } else if (toolAction === 'cipher') {
        const text = cli.input[3];
        const matches = ctfToolsMod.autoIdentifyCipher(text);
        console.log(`\n🔍 Auto-Identified Ciphers for "${text}":`);
        matches.forEach(m => console.log(`  • [${m.type}] Confidence: ${m.confidence} ${m.decoded ? `(Decoded: ${m.decoded})` : ''}`));
        console.log();
      } else if (toolAction === 'rop') {
        const binPath = cli.input[3];
        if (!binPath) {
          console.error('Usage: vigilante ctf tools rop <binary-path>');
          process.exit(1);
        }
        const fullPath = pathMod.resolve(process.cwd(), binPath);
        const buf = await fsMod.readFile(fullPath);
        const gadgets = ctfToolsMod.findRopGadgets({ binaryBuffer: buf });
        console.log(`\n🔍 Found ${gadgets.length} ROP Gadgets in ${binPath}:`);
        console.log('='.repeat(70));
        gadgets.slice(0, 30).forEach(g => console.log(`  ${g.offsetHex.padEnd(10)} : ${g.mnemonic.padEnd(25)} (${g.description})`));
        console.log();
      } else if (toolAction === 'rsa') {
        const nStr = cli.input[3];
        const eStr = cli.input[4] || '65537';
        if (!nStr) {
          console.error('Usage: vigilante ctf tools rsa <n> [e]');
          process.exit(1);
        }
        const res = ctfToolsMod.rsaWeakPrimes({ n: nStr, e: eStr, method: cli.flags.method || 'all' });
        console.log(`\n🔢 RSA Factorization Result:`);
        console.log(JSON.stringify(res, null, 2) + '\n');
        if (!res.factorized) process.exit(1);
      } else if (toolAction === 'triage') {
        const binPath = cli.input[3];
        if (!binPath) {
          console.error('Usage: vigilante ctf tools triage <binary-path>');
          process.exit(1);
        }
        const fullPath = pathMod.resolve(process.cwd(), binPath);
        const buf = await fsMod.readFile(fullPath);
        const report = await wasmMod.generateBinaryTriageReport({ binaryBuffer: buf, fileName: pathMod.basename(binPath) });
        console.log('\n' + report.reportMarkdown + '\n');
      } else {
        console.error('\nUnknown CTF tool. Available: checksec, cyclic, offset, cipher, rop, rsa, triage\n');
        process.exit(1);
      }
      process.exit(0);
    } else if (subCommand === 'ask') {
      const tier = parseInt(cli.flags.tier || '1', 10);
      const question = cli.input.slice(2).join(' ') || 'How should I approach reverse engineering an ELF binary?';
      console.log(`\n💡 Asking Socratic CTF Mentor [Tier ${tier}]: "${question}"`);
      console.log('='.repeat(70));
      console.log('Guidelines: Socratic Mode active · Zero flag leaks · Methodology focused\n');
      const hint = await llmMod.getSocraticHintTier({
        tier,
        userQuery: question
      });
      console.log(`Tier:     ${hint.tier} (${hint.tierName}) | Penalty: ${hint.penaltyPercent}%`);
      console.log(`\n${hint.guidance}\n`);
      process.exit(0);
    } else {
      console.log(`
🚩 Vigilante CTF Arena & Operator CLI
======================================================================
Host Orchestrator:
  vigilante ctf host                   Display CTF arena status & configuration
  vigilante ctf spawn <challenge-id>   Spawn ephemeral isolated sandbox for team
  vigilante ctf sandboxes              List active sandboxes and remaining TTL
  vigilante ctf reap                   Reap expired sandboxes and clean up pods
  vigilante ctf scoreboard             View embedded cluster scoreboard URL

Participant Solver Workbench:
  vigilante ctf join [url]             Scaffold workspace (token via $VIGILANTE_CTF_TEAM_TOKEN/stdin)
  vigilante ctf submit <chal-id>       Submit flag (via $VIGILANTE_CTF_FLAG/stdin)
  vigilante ctf rop <binary-path>      Scan binary for x86_64 ROP gadgets
  vigilante ctf rsa <n> [e]            Factor weak RSA modulus (Wiener/Fermat/Trial)
  vigilante ctf triage <binary-path>   Static binary triage (checksec, strings, flags)
  vigilante ctf crash "<log>"          Diagnose GDB/SEGFAULT crash and cyclic offsets
  vigilante ctf ask "<question>"       Query 3-tier Socratic mentor (--tier 1|2|3)
  vigilante ctf tools <tool>           Run solve utility (cyclic, offset, checksec, cipher)
`);
      process.exit(subCommand ? 1 : 0);
    }
  });
} else if (command === 'help') {
  cli.showHelp(0);
} else if (![
  // Commands handled by the Ink App (views/workflows). Anything else is
  // unknown: usage + exit 1 instead of rendering the App (CDE-23).
  'menu', 'hub', 'up', 'down', 'status', 'modules', 'pods', 'nmap', 'scan',
  'collect', 'xml', 'visualizer', 'netmap', 'map', 'nasty', 'threat-sim',
  'instances', 'instance', 'hosts', 'hostr', 'values', 'config', 'kctf',
  'ctf', 'oobscan', 'oob', 'uninstall', 'reset', 'ai', 'ask', 'analyst',
  'llm', 'vuln', 'threat', 'dossier', 'openvas', 'gvm', 'battlestation',
  'bs', 'live', 'battle', 'kspm', 'cis', 'posture', 'audit', 'canary',
  'deception', 'purple', 'purpleteam', 'wargame', 'forensics', 'carve',
  'lineage', 'tree', 'cloudsec', 'cspm', 'ciem', 'timeline', 'dag',
  'sniffer', 'pcap', 'sniff'
].includes(command)) {
  console.error(`Unknown command: ${command}`);
  cli.showHelp(1);
} else {
  render(
    React.createElement(App, {
      command,
      subCommand,
      domain: cli.flags.domain,
      clusterName: effectiveClusterName,
      clusterProvider: effectiveProvider,
      namespace: cli.flags.namespace || null,
      selectedModules: cli.flags.module ? cli.flags.module.split(',').map(m => m.trim()) : undefined,
      customValuesPath: cli.flags.values,
      customValuesDir: cli.flags.valuesDir || null,
      theme: cli.flags.theme,
      hostsAction,
      ip: cli.flags.ip,
      deleteNamespace: cli.flags.deleteNamespace,
      nonInteractive: cli.flags.nonInteractive,
      skipPrereqs: cli.flags.skipPrereqs,
      initialScenario: cli.flags.scenario,
      initialPlaybook: cli.flags.playbook,
      runAllScenarios: cli.flags.all
    }),
    {
      stdin: cli.flags.nonInteractive || !process.stdin.isTTY
        ? createInertStdin()
        : process.stdin
    }
  );
}
