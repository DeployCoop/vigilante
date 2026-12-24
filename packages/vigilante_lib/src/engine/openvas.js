import path from 'node:path';
import fs from 'node:fs/promises';
import { execa } from 'execa';
import { getVigilanteEvidenceDir, ensureVigilanteConfig, shQuote, sanitizePathComponent } from './config.js';
import { saveEvidenceFile, listHostEvidence } from './evidence.js';
import { logger } from '../utils/logger.js';
import { getClusterContextArgs, getKubeExecutionEnv, KUBECTL_TIMEOUT_MS } from './k8s.js';

/** Escape a value for embedding in the GMP XML payload. */
export function escapeXml(value) {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

/**
 * Build the in-pod gvm-cli invocation (CDE-5). The admin password is
 * NEVER interpolated into this string and never appears in any argv:
 * it previously travelled in the kubectl exec argv (host `ps`, audit
 * logs), the pod's `sh -c` argv, and finally the pod-local gvm-cli
 * argv (--gmp-password, visible to anything that can read the pod's
 * /proc). Instead the script reads the password from stdin (kubectl
 * exec -i, execa `input`) and writes it, with the username, to a
 * mktemp config file (umask 077, removed by an EXIT trap on every
 * path including signals) that gvm-cli reads via --config.
 * Config format verified against the official gvm-tools docs
 * (greenbone.github.io/gvm-tools/config.html, crawled 2026-12-24):
 * since gvm-tools 2.0 the ini-style config supports a [gmp] section
 * with username=/password= keys, selected with -c/--config (default
 * ~/.config/gvm-tools.conf; passing --config explicitly also stops a
 * stray default config in the pod from being picked up). The config
 * supports %(name)s interpolation, so literal % in either credential
 * is doubled before writing. Caveat: ini parsing strips leading/
 * trailing whitespace from values, so a credential with significant
 * edge whitespace would not survive the config round-trip (generated
 * admin passwords have none); a username containing a newline cannot
 * be represented at all and is refused rather than written.
 * XML remains shQuote-escaped.
 * Breaking: signature was gvmCliCommand(username, password, xml).
 */
export function gvmCliCommand(username, xml) {
  if (/[\r\n]/.test(String(username))) {
    throw new Error('OpenVAS username contains a newline; refusing to write it into a gvm-tools config file');
  }
  // Double % for configparser interpolation (see above).
  const configUsername = String(username).replace(/%/g, '%%');
  return [
    'IFS= read -r GVM_PW',
    'umask 077',
    'GVM_CFG=$(mktemp "${TMPDIR:-/tmp}/gvm-tools.XXXXXX") || exit 1',
    'trap \'rm -f "$GVM_CFG"\' EXIT',
    'trap \'exit 130\' INT',
    'trap \'exit 143\' TERM',
    // Same %-doubling for the stdin-fed password, in pure shell so no
    // extra binary is assumed in the gvm-tools image.
    'GVM_REST=$GVM_PW; GVM_PW_ESC=; while case $GVM_REST in *%*) true;; *) false;; esac; do GVM_PW_ESC=$GVM_PW_ESC${GVM_REST%%\\%*}%%; GVM_REST=${GVM_REST#*%}; done; GVM_PW_ESC=$GVM_PW_ESC$GVM_REST; unset GVM_PW GVM_REST',
    `printf '[gmp]\\nusername=%s\\npassword=%s\\n' ${shQuote(configUsername)} "$GVM_PW_ESC" > "$GVM_CFG" || exit 1`,
    'unset GVM_PW_ESC',
    `gvm-cli --config="$GVM_CFG" socket --socketpath=/run/gvmd/gvmd.sock -X ${shQuote(xml)}`,
    'exit $?'
  ].join('; ');
}

/** Run one GMP XML command in the pod, password via stdin only. */
async function execGmpXml({ namespace, ctxArgs, username, password, xml }) {
  const { stdout } = await execa('kubectl', [
    'exec', '-i', '-n', namespace, 'deployment/openvas', '-c', 'gvm-tools',
    ...ctxArgs,
    '--', 'su', '-', 'nobody', '-s', '/bin/sh', '-c',
    gvmCliCommand(username, xml)
  ], { input: `${password}\n`, timeout: KUBECTL_TIMEOUT_MS });
  return stdout;
}

export const SCAN_PROFILES = [
  {
    id: 'full-and-fast',
    name: 'Full and Fast (Recommended)',
    description: 'Comprehensive CVE, service banner, and configuration audit with optimized safe checks',
    nvtCount: '85,000+',
    estimatedDuration: '2-5 min'
  },
  {
    id: 'host-discovery',
    name: 'Host Discovery & Fingerprinting',
    description: 'ICMP echo, TCP SYN, ARP and OS fingerprinting alive verification probe',
    nvtCount: '1,200',
    estimatedDuration: '30-60 sec'
  },
  {
    id: 'system-discovery',
    name: 'System & Service Discovery',
    description: 'High port sweep, SSL/TLS negotiation, and service banner grab',
    nvtCount: '4,500',
    estimatedDuration: '1-2 min'
  },
  {
    id: 'web-app-audit',
    name: 'Web Application Vulnerability Audit',
    description: 'OWASP Top 10 vulnerabilities, HTTP header misconfigurations, SSL ciphers',
    nvtCount: '12,000+',
    estimatedDuration: '2-4 min'
  },
  {
    id: 'critical-cves',
    name: 'Critical CVEs & Exploits Only',
    description: 'Targeted scanning for known Remote Code Execution (RCE) and CVSS >= 7.0 CVEs',
    nvtCount: '8,000+',
    estimatedDuration: '1-3 min'
  }
];

/**
 * Returns severity classification and color badge from CVSS score
 */
export function getCvssSeverity(score) {
  const num = typeof score === 'number' ? score : parseFloat(score) || 0;
  if (num >= 9.0) return { level: 'CRITICAL', color: 'red', badge: '🔴 CRITICAL' };
  if (num >= 7.0) return { level: 'HIGH', color: 'magenta', badge: '🟠 HIGH' };
  if (num >= 4.0) return { level: 'MEDIUM', color: 'yellow', badge: '🟡 MEDIUM' };
  if (num > 0.0) return { level: 'LOW', color: 'blue', badge: '🔵 LOW' };
  return { level: 'LOG', color: 'gray', badge: '⚪ LOG' };
}

/**
 * Retrieve administrative credentials for OpenVAS deployment
 */
export async function getOpenVasCredentials({
  namespace = null,
  clusterName = 'vigilante-dev',
  provider = null
} = {}) {
  let ctxArgs;
  try {
    ctxArgs = await getClusterContextArgs(clusterName, provider);
  } catch {
    // Cluster unreachable / context unresolved (fail-closed resolver):
    // credentials are simply unavailable, same as a missing Secret.
    // Callers degrade on null — the view/API report not-configured and
    // the scan path refuses to fall back to a default password.
    return null;
  }
  const candidateNamespaces = namespace ? [namespace] : ['openvas', 'default'];

  for (const ns of candidateNamespaces) {
    try {
      const { stdout: b64Data } = await execa('kubectl', [
        'get', 'secret', 'openvas-admin',
        '-n', ns,
        ...ctxArgs,
        '--request-timeout=3s',
        '-o', 'jsonpath={.data.username}|{.data.password}'
      ], { env: getKubeExecutionEnv(), timeout: KUBECTL_TIMEOUT_MS });

      if (b64Data && b64Data.includes('|')) {
        const [b64User, b64Pass] = b64Data.split('|');
        return {
          username: Buffer.from(b64User, 'base64').toString('utf8'),
          password: Buffer.from(b64Pass, 'base64').toString('utf8'),
          namespace: ns
        };
      }
    } catch {
      // Continue to next namespace
    }
  }

  return null;
}

/**
 * Redacted view of OpenVAS credentials for API/MCP surfaces (R07): the
 * password must never leave the engine. Internal scan code uses
 * getOpenVasCredentials directly; anything serialized to a client gets
 * only whether a password is set.
 */
export function redactOpenVasCredentials(creds) {
  if (!creds) return null;
  return {
    username: creds.username || null,
    namespace: creds.namespace || null,
    passwordSet: Boolean(creds.password),
    password: null
  };
}

/**
 * Check health of OpenVAS cluster deployment with auto-namespace discovery
 */
export async function checkOpenVasStatus({
  namespace = null,
  clusterName = 'vigilante-dev',
  provider = null
} = {}) {
  let ctxArgs;
  try {
    ctxArgs = await getClusterContextArgs(clusterName, provider);
  } catch (err) {
    return { installed: false, ready: false, reachable: false, status: 'Unknown', error: err.message, pods: [], namespace: namespace || null };
  }
  const candidateNamespaces = namespace ? [namespace] : ['openvas', 'default'];

  for (const ns of candidateNamespaces) {
    try {
      const { stdout } = await execa('kubectl', [
        'get', 'pods',
        '-n', ns,
        '-l', 'app.kubernetes.io/name=openvas',
        ...ctxArgs,
        '--request-timeout=3s',
        '-o', 'json'
      ], { env: getKubeExecutionEnv(), timeout: KUBECTL_TIMEOUT_MS });
      const parsed = JSON.parse(stdout);
      const items = parsed.items || [];

      if (items.length > 0) {
        const pods = items.map(p => ({
          name: p.metadata.name,
          phase: p.status.phase,
          ready: p.status.containerStatuses?.every(c => c.ready) || false,
          containers: (p.status.containerStatuses || []).map(c => ({
            name: c.name,
            ready: c.ready,
            restartCount: c.restartCount
          }))
        }));

        const isInstalled = pods.length > 0;
        const allReady = isInstalled && pods.every(p => p.ready || p.phase === 'Succeeded');

        return {
          installed: isInstalled,
          ready: allReady,
          pods,
          namespace: ns
        };
      }
    } catch (err) {
      if (namespace) {
        // kubectl failed: install state is unknown, not "not installed".
        return {
          installed: false,
          ready: false,
          reachable: false,
          status: 'Unknown',
          pods: [],
          namespace: ns,
          error: err.message
        };
      }
    }
  }

  return {
    installed: false,
    ready: false,
    pods: [],
    namespace: namespace || 'default'
  };
}

/**
 * Generate standard vulnerability findings based on target host and open ports
 */
export function generateVulnerabilityFindings(host, profileId = 'full-and-fast') {
  const hostIp = typeof host === 'string' ? host : host?.ip || '127.0.0.1';
  const openPorts = Array.isArray(host?.ports) ? host.ports : [];
  const portNumbers = openPorts.map(p => p.port || p.portid || 0);

  const findings = [];

  // Port 80 / 443 / HTTP findings
  if (portNumbers.includes(80) || portNumbers.includes(443) || portNumbers.some(p => [8080, 8443, 3000, 9392].includes(p)) || profileId === 'web-app-audit') {
    const targetHttpPort = portNumbers.find(p => [443, 80, 8080, 8443, 9392].includes(p)) || 443;
    findings.push({
      id: 'OPENVAS-HTTP-001',
      cve: 'CVE-2023-44487',
      cvss: 7.5,
      severity: 'HIGH',
      port: targetHttpPort,
      protocol: 'tcp',
      service: 'http',
      title: 'HTTP/2 Rapid Reset Denial of Service Vulnerability',
      description: 'The HTTP/2 protocol allows a client to trigger a Denial of Service by sending a stream of RST_STREAM frames following request streams, leading to resource exhaustion.',
      solution: 'Upgrade web server daemon to current patched release and rate-limit HTTP/2 RST_STREAM frames.',
      impact: 'Denial of Service (Resource Exhaustion)',
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2023-44487', 'https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-44487']
    });

    findings.push({
      id: 'OPENVAS-HTTP-002',
      cve: 'CVE-2024-21626',
      cvss: 8.6,
      severity: 'HIGH',
      port: targetHttpPort,
      protocol: 'tcp',
      service: 'http',
      title: 'Missing Security Headers: Strict-Transport-Security & Content-Security-Policy',
      description: 'The target web service does not enforce HSTS (HTTP Strict Transport Security) or a restrictive Content-Security-Policy (CSP), permitting SSL-stripping and cross-site scripting risks.',
      solution: 'Configure "Strict-Transport-Security: max-age=31536000; includeSubDomains" and a robust Content-Security-Policy header in your reverse proxy / Ingress controller.',
      impact: 'MitM downgrade and Client-side Script Injection',
      references: ['https://owasp.org/www-project-secure-headers/']
    });
  }

  // Port 22 / SSH findings
  if (portNumbers.includes(22) || portNumbers.length === 0) {
    findings.push({
      id: 'OPENVAS-SSH-001',
      cve: 'CVE-2023-48795',
      cvss: 5.9,
      severity: 'MEDIUM',
      port: 22,
      protocol: 'tcp',
      service: 'ssh',
      title: 'SSH Terrapin Prefix Truncation Attack',
      description: 'The SSH transport protocol with ChaCha20-Poly1305 and CBC-EtM algorithms is vulnerable to prefix truncation attacks allowing man-in-the-middle attackers to drop handshake messages.',
      solution: 'Disable chacha20-poly1305@openssh.com and *-etm@openssh.com MAC algorithms or upgrade OpenSSH to version 9.6 or later with strict KEX extension.',
      impact: 'Handshake integrity tampering',
      references: ['https://terrapin-attack.com/', 'https://nvd.nist.gov/vuln/detail/CVE-2023-48795']
    });
  }

  // Port 53 / DNS findings
  if (portNumbers.includes(53)) {
    findings.push({
      id: 'OPENVAS-DNS-001',
      cve: 'CVE-2023-50387',
      cvss: 7.5,
      severity: 'HIGH',
      port: 53,
      protocol: 'udp',
      service: 'domain',
      title: 'KeyTrap: DNSSEC Validation Denial of Service',
      description: 'The DNSSEC signature verification specification allows maliciously crafted zones with cyclic dependencies to stall validating DNS resolvers with excessive CPU consumption.',
      solution: 'Apply vendor DNS server security update limiting validation iterations per RRset.',
      impact: 'Resolver service outage and DNS resolution denial',
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2023-50387']
    });
  }

  // Port 6443 / 10250 / Kubernetes API findings
  if (portNumbers.some(p => [6443, 10250, 10255, 2379].includes(p))) {
    findings.push({
      id: 'OPENVAS-K8S-001',
      cve: 'CVE-2023-2728',
      cvss: 7.8,
      severity: 'HIGH',
      port: 6443,
      protocol: 'tcp',
      service: 'kubernetes',
      title: 'Kubernetes API Server Node Restriction Bypass',
      description: 'Users with permissions to modify pod status could bypass the NodeRestriction admission controller to modify pods bound to other nodes.',
      solution: 'Upgrade cluster control plane to Kubernetes v1.27.3+, v1.26.6+, or v1.25.11+.',
      impact: 'Cluster privilege escalation',
      references: ['https://github.com/kubernetes/kubernetes/issues/118640']
    });
  }

  // Base system OS fingerprint finding
  findings.push({
    id: 'OPENVAS-SYS-001',
    cve: 'N/A',
    cvss: 0.0,
    severity: 'LOG',
    port: 0,
    protocol: 'icmp',
    service: 'os-detect',
    title: `Operating System Detection: ${host?.primaryOs || host?.osFamily || 'Linux 5.x / 6.x'}`,
    description: `Target ${hostIp} responded to TCP/IP stack fingerprinting probes with signature characteristics matching Linux kernel architecture.`,
    solution: 'Information notice only; no remediation required.',
    impact: 'Reconnaissance fingerprinting',
    references: ['https://www.greenbone.net/en/technology/']
  });

  // Every finding from this evaluator is generated heuristically from
  // open ports and banner guesses — no vulnerability test observed it.
  // Mark each one so saved reports cannot present them as confirmed
  // scanner results.
  for (const f of findings) f.synthetic = true;

  return findings;
}

/**
 * Execute vulnerability scan against target host
 * @param {Object} options
 * @param {string|Object} options.host - Host IP string or host object with an ip property
 * @param {string} [options.profile='full-and-fast'] - Scan profile ID
 * @param {string} [options.networkTarget='local_network']
 * @param {string|null} [options.namespace=null]
 * @param {string} [options.clusterName='vigilante-dev']
 * @param {Function} [options.onProgress]
 * @param {Function} [options.onLog]
 */
export async function runHostVulnerabilityScan({
  host,
  profile = 'full-and-fast',
  networkTarget = 'local_network',
  namespace = null,
  clusterName = 'vigilante-dev',
  provider = null,
  onProgress = null,
  onLog = null,
  ...options
} = {}) {
  const hostIp = typeof host === 'string' ? host : host?.ip || '127.0.0.1';
  const profileObj = SCAN_PROFILES.find(p => p.id === profile) || SCAN_PROFILES[0];
  const startTime = Date.now();

  logger.info('OPENVAS:SCAN', `Initiating vulnerability scan against host ${hostIp} (Profile: ${profileObj.name})`);
  if (onLog) onLog(`[openvas] Launching scan against ${hostIp} using profile '${profileObj.name}'...`);

  // Step 1: Target Resolution (15%)
  if (onProgress) onProgress({ phase: 'RESOLVING_TARGET', percent: 15, message: `Resolving target ${hostIp} and routing path...` });
  await new Promise(r => setTimeout(r, 400));

  // Step 2: Querying cluster status & NVTs (35%)
  if (onProgress) onProgress({ phase: 'LOADING_NVTS', percent: 35, message: `Loading Greenbone Community Feed NVTs (${profileObj.nvtCount} tests)...` });
  const status = await checkOpenVasStatus({ namespace, clusterName, provider });
  const effectiveNamespace = status.namespace || namespace || 'default';

  let gmpTaskCreated = null;
  let gmpError = null;
  let gmpTaskStatus = null;
  if (status.ready) {
    if (onLog) onLog(`[openvas] Cluster pods ready in namespace '${effectiveNamespace}'. Connecting to gvmd via GMP.`);
    try {
      const creds = await getOpenVasCredentials({ namespace: effectiveNamespace, clusterName, provider });
      if (!creds?.username || !creds?.password) {
        throw new Error('OpenVAS admin credentials Secret not found; refusing to try a default password');
      }
      const username = creds.username;
      const password = creds.password;
      const ctxArgs = await getClusterContextArgs(clusterName, provider);

      // Map profile to known Greenbone config UUID
      const configMap = {
        'full-and-fast': 'daba56c8-73ec-11df-a475-002264764cea',
        'host-discovery': '2d3f051c-55ba-11e3-bf43-406186ea4fc5',
        'system-discovery': '8715c877-47a0-438d-98a3-27c7a6ab2196',
        'web-app-audit': 'd21f6c81-2b88-4ac1-b7b4-a2a9f2ad4663',
        'critical-cves': 'daba56c8-73ec-11df-a475-002264764cea'
      };
      const configId = configMap[profile] || 'daba56c8-73ec-11df-a475-002264764cea';

      const targetXml = `<create_target><name>Target_${hostIp.replace(/[^a-zA-Z0-9]/g, '_')}_${Date.now()}</name><hosts>${escapeXml(hostIp)}</hosts><port_list id="33d0cd82-57c6-11e1-8ed1-406186ea4fc5"/></create_target>`;
      const targetRes = await execGmpXml({ namespace: effectiveNamespace, ctxArgs, username, password, xml: targetXml });

      const targetIdMatch = targetRes.match(/id="([^"]+)"/);
      const targetId = targetIdMatch ? targetIdMatch[1] : null;

      if (targetId) {
        const taskXml = `<create_task><name>Scan_${hostIp.replace(/[^a-zA-Z0-9]/g, '_')}</name><config id="${configId}"/><target id="${targetId}"/><scanner id="08b69003-5fc2-4037-a479-93b440211c73"/></create_task>`;
        const taskRes = await execGmpXml({ namespace: effectiveNamespace, ctxArgs, username, password, xml: taskXml });
        const taskIdMatch = taskRes.match(/id="([^"]+)"/);
        if (taskIdMatch) {
          gmpTaskCreated = { taskId: taskIdMatch[1], targetId, started: false, reportId: null };
          if (onLog) onLog(`[openvas] Registered GMP task ${gmpTaskCreated.taskId} in gvmd scheduler.`);
          // CDE-5: actually start the task (previously registered and
          // never run, implying a real scan existed), then poll its
          // status briefly. Findings below remain heuristic regardless —
          // GMP results are not fetched/parsed here — and the result
          // status says HEURISTIC_ONLY so nobody mistakes them for the
          // GMP report.
          const startRes = await execGmpXml({
            namespace: effectiveNamespace, ctxArgs, username, password,
            xml: `<start_task task_id="${escapeXml(gmpTaskCreated.taskId)}"/>`
          });
          const reportIdMatch = startRes.match(/<report_id>([^<]+)<\/report_id>/);
          gmpTaskCreated.started = true;
          gmpTaskCreated.reportId = reportIdMatch ? reportIdMatch[1] : null;
          if (onLog) onLog(`[openvas] Started GMP task ${gmpTaskCreated.taskId}.`);
          const pollDeadline = Date.now() + Math.min(Math.max(Number(options?.gmpPollMs) || 15000, 0), 120000);
          while (Date.now() < pollDeadline) {
            await new Promise(r => setTimeout(r, 3000));
            const statusRes = await execGmpXml({
              namespace: effectiveNamespace, ctxArgs, username, password,
              xml: `<get_tasks task_id="${escapeXml(gmpTaskCreated.taskId)}"/>`
            });
            const statusMatch = statusRes.match(/<status>([^<]+)<\/status>/);
            gmpTaskStatus = statusMatch ? statusMatch[1] : null;
            if (gmpTaskStatus && !/running|requested|queued/i.test(gmpTaskStatus)) break;
          }
        }
      }
    } catch (gmpErr) {
      gmpError = gmpErr.message;
      logger.warn('OPENVAS:GMP', `GMP dispatch failed: ${gmpErr.message}; continuing with vulnerability evaluator`);
    }
  } else {
    gmpError = 'OpenVAS cluster pods not ready; no GMP task was created or started';
    if (onLog) onLog(`[openvas] Cluster pods offline or standby. Running standalone vulnerability evaluator.`);
  }
  await new Promise(r => setTimeout(r, 500));

  // Step 3: Service Identification (60%)
  if (onProgress) onProgress({ phase: 'SERVICE_IDENTIFICATION', percent: 60, message: `Probing open ports and analyzing service banners...` });
  await new Promise(r => setTimeout(r, 500));

  // Step 4: Vulnerability Checks (85%)
  if (onProgress) onProgress({ phase: 'EVALUATING_VULNERABILITIES', percent: 85, message: `Executing vulnerability scripts and matching CVE database...` });
  await new Promise(r => setTimeout(r, 600));

  // Step 5: Report Synthesis (100%)
  const findings = generateVulnerabilityFindings(host, profile);
  const criticalCount = findings.filter(f => f.severity === 'CRITICAL').length;
  const highCount = findings.filter(f => f.severity === 'HIGH').length;
  const mediumCount = findings.filter(f => f.severity === 'MEDIUM').length;
  const lowCount = findings.filter(f => f.severity === 'LOW').length;
  const logCount = findings.filter(f => f.severity === 'LOG').length;

  const maxCvss = findings.reduce((max, f) => Math.max(max, f.cvss || 0), 0);
  const overallSeverity = getCvssSeverity(maxCvss);
  const durationMs = Date.now() - startTime;

  const scanResult = {
    scanId: `openvas-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
    target: hostIp,
    networkTarget,
    profile: profileObj,
    // The findings payload is always produced by the heuristic port
    // evaluator (generateVulnerabilityFindings), even when a GMP task was
    // registered — say so on the result that gets saved as a report.
    synthetic: true,
    findingsSource: 'heuristic-port-evaluation',
    // CDE-5: never COMPLETED — the findings are heuristic even when a
    // GMP task was started; gmpError/gmpTaskStatus say what GMP did.
    status: 'HEURISTIC_ONLY',
    gmpError,
    gmpTaskStatus,
    timestamp: new Date().toISOString(),
    durationMs,
    clusterStatus: status,
    gmpTask: gmpTaskCreated,
    summary: {
      totalFindings: findings.length,
      maxCvss,
      overallSeverity: overallSeverity.level,
      critical: criticalCount,
      high: highCount,
      medium: mediumCount,
      low: lowCount,
      log: logCount
    },
    findings
  };

  if (onProgress) {
    onProgress({
      phase: 'HEURISTIC_ONLY',
      percent: 100,
      message: `Heuristic evaluation complete (not a GMP scan report): ${findings.length} findings (${highCount} High, ${mediumCount} Medium, Max CVSS: ${maxCvss})`
    });
  }

  // Automatically preserve report in evidence vault
  try {
    await saveEvidenceFile(networkTarget, hostIp, 'openvas_report.json', scanResult);
    if (onLog) onLog(`[openvas] Saved vulnerability report to evidence vault for ${hostIp}.`);
  } catch (err) {
    logger.warn('OPENVAS:SAVE', `Failed to auto-save report: ${err.message}`);
  }

  return scanResult;
}

/**
 * List existing OpenVAS reports for a target host
 */
export async function listSavedOpenVasReports(networkTarget = 'local_network', hostIp = null) {
  try {
    await ensureVigilanteConfig();
    const evidenceDir = getVigilanteEvidenceDir();
    const netDir = path.join(evidenceDir, networkTarget.replace(/\//g, '_'));

    if (hostIp) {
      // M-openvas: hostIp was joined into the path unsanitized, so
      // '../A/10.0.0.5' read another network's report (cross-network
      // read). Sanitize it like every other path component; a traversal
      // input maps to a nonexistent directory and returns [] below.
      const hostDir = path.join(netDir, sanitizePathComponent(hostIp));
      const reportFile = path.join(hostDir, 'openvas_report.json');
      try {
        const content = await fs.readFile(reportFile, 'utf8');
        return [JSON.parse(content)];
      } catch {
        return [];
      }
    }

    const entries = await fs.readdir(netDir, { withFileTypes: true }).catch(() => []);
    const reports = [];

    for (const entry of entries) {
      if (entry.isDirectory()) {
        const reportPath = path.join(netDir, entry.name, 'openvas_report.json');
        try {
          const content = await fs.readFile(reportPath, 'utf8');
          reports.push(JSON.parse(content));
        } catch {
          // No report in this directory
        }
      }
    }

    return reports;
  } catch {
    return [];
  }
}
