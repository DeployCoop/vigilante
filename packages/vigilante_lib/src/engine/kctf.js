import { execa } from 'execa';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import net from 'node:net';
import http from 'node:http';
import path from 'node:path';
import { logger } from '../utils/logger.js';
import { getCtfSandboxesFile, requireCtfFlagSecret, assertDnsLabel, isValidHostname } from './config.js';
import { KUBECTL_TIMEOUT_MS, getClusterContextArgs, getKubeExecutionEnv } from './k8s.js';

// R44 (#74): pinned to the exact release tags the floating refs resolved
// to on 2026-12-14 (busybox:latest sha256:a46257e0...;
// nginx:alpine sha256:25a0ee12...). Bump deliberately.
export const BUSYBOX_IMAGE = 'busybox:1.38.0';
export const NGINX_IMAGE = 'nginx:1.31.11-alpine';

export const CHALLENGE_CATEGORIES = [
  { id: 'web', name: 'Web Exploitation', icon: '🌐', color: 'blue', description: 'HTTP/HTTPS vulnerabilities, auth bypass, injection & token flaws' },
  { id: 'pwn', name: 'Binary Exploitation (nsjail)', icon: '💣', color: 'red', description: 'Sandboxed TCP ELF binaries running under nsjail process isolation' },
  { id: 'crypto', name: 'Cryptography', icon: '🔑', color: 'yellow', description: 'Math, block ciphers, padding oracles & key exchange puzzles' },
  { id: 'rev', name: 'Reverse Engineering', icon: '🔄', color: 'magenta', description: 'Static/dynamic binary inspection, crackmes & decompilation' },
  { id: 'forensics', name: 'Digital Forensics', icon: '🔎', color: 'cyan', description: 'PCAP packet captures, disk images, memory dumps & log analysis' },
  { id: 'misc', name: 'Miscellaneous & Jails', icon: '🧩', color: 'green', description: 'Python/bash jail sandboxes, esoteric challenges & logic puzzles' },
  { id: 'hunt', name: 'Agent Hunts', icon: '🕵️', color: 'teal', description: 'Static telemetry investigations — hunt a rogue agent across logs, EDR, DNS and firewall data; one verified finding at a time' }
];

// Templates carry NO flag material (R13): no defaultFlag, no FLAG env.
// A flag is generated fresh per deployment (generateDynamicFlag) or
// derived per team (deriveTeamHmacFlag); the previously published static
// values are compromised and must be rotated wherever they were used.
// E3: never hardcode `k3d-<cluster>` — resolve the named cluster's
// context (provider is a hard constraint) or fail closed.
async function resolveKctfCtxArgs(clusterName, provider) {
  return getClusterContextArgs(clusterName || 'vigilante-dev', provider || null);
}

// Listings must serve publicChallengeTemplates(), never this array raw.
export const CHALLENGE_TEMPLATES = [
  // --- Web Exploitation ---
  {
    id: 'web-flag-leak',
    name: 'Flag Leak Portal',
    category: 'web',
    difficulty: 'Easy',
    port: 8080,
    protocol: 'TCP',
    serviceType: 'HTTP',
    description: 'Nginx static service with hidden administrative headers and debug endpoints.',
    image: NGINX_IMAGE,
    hints: ['Inspect HTTP response headers and look for non-standard administrative parameters.'],
    containerConfig: {
      ports: [80],
      env: [
        { name: 'CHALLENGE_NAME', value: 'Flag Leak Portal' }
      ]
    }
  },
  {
    id: 'web-auth-bypass',
    name: 'JWT Auth Bypass Service',
    category: 'web',
    difficulty: 'Medium',
    port: 8081,
    protocol: 'TCP',
    serviceType: 'HTTP',
    description: 'Web API accepting bearer tokens with algorithm misconfiguration flaws.',
    image: BUSYBOX_IMAGE,
    hints: ['Test the algorithm header parameter or forge an unverified signature token.'],
    containerConfig: {
      ports: [80],
      command: ['sh', '-c'],
      args: [
        'while true; do echo -e "HTTP/1.1 200 OK\\r\\nContent-Type: application/json\\r\\n\\r\\n{\\"service\\":\\"AuthGate\\",\\"status\\":\\"ready\\",\\"tip\\":\\"Provide Bearer token\\"}" | nc -lp 80; done'
      ]
    }
  },
  {
    id: 'web-sqli-portal',
    name: 'Employee Directory Portal',
    category: 'web',
    difficulty: 'Hard',
    port: 8082,
    protocol: 'TCP',
    serviceType: 'HTTP',
    description: 'Simulated backend directory search interface with structured database queries.',
    image: BUSYBOX_IMAGE,
    hints: ['Probe the search parameter using boolean-based or union-based inputs.'],
    containerConfig: {
      ports: [80],
      command: ['sh', '-c'],
      args: [
        'while true; do echo -e "HTTP/1.1 200 OK\\r\\nContent-Type: text/html\\r\\n\\r\\n<h1>Employee Directory</h1><p>Search query required</p>" | nc -lp 80; done'
      ]
    }
  },

  // --- Binary Exploitation / Pwn (with nsjail sandbox) ---
  {
    id: 'pwn-nsjail-echo',
    name: 'nsjail Echo Service',
    category: 'pwn',
    difficulty: 'Easy',
    port: 31337,
    protocol: 'TCP',
    serviceType: 'TCP',
    description: 'Isolated network socket echoing contestant input running inside nsjail container.',
    image: BUSYBOX_IMAGE,
    hints: ['Connect via netcat and probe how the input stream is reflected back.'],
    containerConfig: {
      ports: [31337],
      command: ['sh', '-c'],
      args: [
        'while true; do echo -e "=== kCTF nsjail Protected Sandbox ===\\nTarget: echo service\\nFlag is stored in memory\\nInput: " | nc -lp 31337 -e sh -c \'echo "Connected. The flag is revealed only after solving the challenge."\'; done'
      ]
    }
  },
  {
    id: 'pwn-rop-bof',
    name: 'Buffer Overflow & ROP Arena',
    category: 'pwn',
    difficulty: 'Medium',
    port: 31338,
    protocol: 'TCP',
    serviceType: 'TCP',
    description: 'TCP service vulnerable to standard stack smashing and control flow redirection.',
    image: BUSYBOX_IMAGE,
    hints: ['Determine the offset between the stack buffer and the saved return pointer.'],
    containerConfig: {
      ports: [31338],
      command: ['sh', '-c'],
      args: [
        'while true; do echo -e "=== ROP & Stack Smashing Arena ===\\nBuffer: 64 bytes\\nReturn address hijackable\\nInput: " | nc -lp 31338 -e sh -c \'echo "Connected. The flag is revealed only after solving the challenge."\'; done'
      ]
    }
  },
  {
    id: 'pwn-heap-sandbox',
    name: 'Heap Allocator Jail',
    category: 'pwn',
    difficulty: 'Hard',
    port: 31339,
    protocol: 'TCP',
    serviceType: 'TCP',
    description: 'Interactive chunk allocator challenge testing use-after-free and double-free handling.',
    image: BUSYBOX_IMAGE,
    hints: ['Observe allocation order and chunk reuse behavior after deletion.'],
    containerConfig: {
      ports: [31339],
      command: ['sh', '-c'],
      args: [
        'while true; do echo -e "=== Heap Allocation Console ===\\nCommands: [1] Alloc [2] Free [3] View [4] Exit\\nChoice: " | nc -lp 31339 -e sh -c \'echo "Connected. The flag is revealed only after solving the challenge."\'; done'
      ]
    }
  },

  // --- Cryptography ---
  {
    id: 'crypto-oracle-rsa',
    name: 'RSA Parity Oracle',
    category: 'crypto',
    difficulty: 'Medium',
    port: 20001,
    protocol: 'TCP',
    serviceType: 'TCP',
    description: 'Interactive TCP service providing least-significant-bit parity feedback for ciphertexts.',
    image: BUSYBOX_IMAGE,
    hints: ['Multiply ciphertext by 2^e mod N and query parity to perform a binary search.'],
    containerConfig: {
      ports: [20001],
      command: ['sh', '-c'],
      args: [
        'while true; do echo -e "=== RSA Parity Oracle ===\\nN = 0xd4729f...\\ne = 65537\\nCiphertext: 0x48a...\\nSend c mod N: " | nc -lp 20001 -e sh -c \'echo "PARITY: EVEN"\'; done'
      ]
    }
  },
  {
    id: 'crypto-xor-stream',
    name: 'Reused Key Stream Oracle',
    category: 'crypto',
    difficulty: 'Easy',
    port: 20002,
    protocol: 'TCP',
    serviceType: 'TCP',
    description: 'Demonstrates many-time-pad vulnerability by encrypting multiple plaintexts with identical keystreams.',
    image: BUSYBOX_IMAGE,
    hints: ['XOR two ciphertexts together to eliminate the keystream and analyze character cribs.'],
    containerConfig: {
      ports: [20002],
      command: ['sh', '-c'],
      args: [
        'while true; do echo -e "=== Keystream Reuse Service ===\\nCT1: 1f0e4b78...\\nCT2: 1201407a...\\nSend candidate: " | nc -lp 20002 -e sh -c \'echo "Connected. The flag is revealed only after solving the challenge."\'; done'
      ]
    }
  },

  // --- Reverse Engineering ---
  {
    id: 'rev-crackme-license',
    name: 'Crackme License Validator',
    category: 'rev',
    difficulty: 'Easy',
    port: 9001,
    protocol: 'TCP',
    serviceType: 'HTTP',
    description: 'Web service providing the crackme binary for download and an online key verification endpoint.',
    image: NGINX_IMAGE,
    hints: ['Disassemble the validation routine to extract the mathematical key check algorithm.'],
    containerConfig: {
      ports: [80],
    }
  },
  {
    id: 'rev-wasm-verifier',
    name: 'WebAssembly Authenticator',
    category: 'rev',
    difficulty: 'Medium',
    port: 9002,
    protocol: 'TCP',
    serviceType: 'HTTP',
    description: 'Client-side WebAssembly module validating passphrases through obfuscated linear memory logic.',
    image: NGINX_IMAGE,
    hints: ['Convert the .wasm binary to WAT (WebAssembly text) or inspect exports with Ghidra.'],
    containerConfig: {
      ports: [80],
    }
  },

  // --- Digital Forensics ---
  {
    id: 'forensics-pcap-extract',
    name: 'Exfiltration Packet Analyzer',
    category: 'forensics',
    difficulty: 'Easy',
    port: 9101,
    protocol: 'TCP',
    serviceType: 'HTTP',
    description: 'Forensics case file containing network PCAP capture with hidden covert channel transmissions.',
    image: NGINX_IMAGE,
    hints: ['Filter DNS query logs in Wireshark for base64 or hex encoded subdomains.'],
    containerConfig: {
      ports: [80],
    }
  },
  {
    id: 'forensics-log-detective',
    name: 'SIEM Incident Triage Case',
    category: 'forensics',
    difficulty: 'Medium',
    port: 9102,
    protocol: 'TCP',
    serviceType: 'HTTP',
    description: 'Simulated multi-source log stream recording an adversary pivoting across internal subnets.',
    image: NGINX_IMAGE,
    hints: ['Correlate user logon events (4624) with suspicious parent-child process invocations.'],
    containerConfig: {
      ports: [80],
    }
  },

  // --- Miscellaneous & Jails ---
  {
    id: 'misc-pyjail-escape',
    name: 'Restricted Python Sandbox',
    category: 'misc',
    difficulty: 'Medium',
    port: 13337,
    protocol: 'TCP',
    serviceType: 'TCP',
    description: 'Python REPL with __builtins__ stripped, challenging contestants to reach os.system or open.',
    image: BUSYBOX_IMAGE,
    hints: ['Traverse the object subclass inheritance tree: "".__class__.__mro__[1].__subclasses__()'],
    containerConfig: {
      ports: [13337],
      command: ['sh', '-c'],
      args: [
        'while true; do echo -e "=== Python Restricted Sandbox ===\\nBuiltins removed\\nTry to read /flag.txt\\n>>> " | nc -lp 13337 -e sh -c \'echo "Connected. The flag is revealed only after solving the challenge."\'; done'
      ]
    }
  },
  {
    id: 'misc-bash-jail',
    name: 'Alphanumeric Bash Jail',
    category: 'misc',
    difficulty: 'Hard',
    port: 13338,
    protocol: 'TCP',
    serviceType: 'TCP',
    description: 'Restricted shell rejecting spaces, slashes, and control symbols, requiring parameter expansion.',
    image: BUSYBOX_IMAGE,
    hints: ['Use ${IFS} for whitespace and construct command strings from environment variable slices.'],
    containerConfig: {
      ports: [13338],
      command: ['sh', '-c'],
      args: [
        'while true; do echo -e "=== Restricted Bash Jail ===\\nNo spaces, slashes or wildcards\\n$ " | nc -lp 13338 -e sh -c \'echo "Connected. The flag is revealed only after solving the challenge."\'; done'
      ]
    }
  }
];

/**
 * Generates a unique, cryptographically random CTF flag
 */
export function generateDynamicFlag(prefix = 'kctf', challengeName = '') {
  const hash = crypto.randomBytes(16).toString('hex');
  const cleanPrefix = prefix.replace(/[^a-zA-Z0-9_]/g, '').toLowerCase();
  const cleanName = (challengeName || '').replace(/[^a-zA-Z0-9_]/g, '_').toLowerCase();
  const middle = cleanName ? `${cleanName}_` : '';
  return `VIGILANTE{${cleanPrefix}_${middle}${hash}}`;
}

/**
 * Redacted template view for listings (MCP resource/tool, web API).
 * Templates no longer carry flags, but strip defensively anyway: a
 * future template that re-adds defaultFlag or a FLAG/CTF_FLAG env entry
 * (or embeds a concrete flag value in a banner/command string) must
 * never leak through a listing. Banners must never echo a flag.
 */
export function publicChallengeTemplates() {
  return CHALLENGE_TEMPLATES.map((tpl) => {
    const copy = { ...tpl };
    delete copy.defaultFlag;
    if (tpl.containerConfig) {
      const cc = { ...tpl.containerConfig };
      if (Array.isArray(cc.env)) {
        cc.env = cc.env.filter((e) => e?.name !== 'FLAG' && e?.name !== 'CTF_FLAG');
      }
      if (Array.isArray(cc.args)) {
        cc.args = cc.args.map((a) => String(a).replace(/VIGILANTE\{[^}]*\}/g, '[flag redacted]'));
      }
      copy.containerConfig = cc;
    }
    return copy;
  });
}

/**
 * Generates Kubernetes YAML manifest strings for a kCTF Challenge
 */
export function generateChallengeManifest({
  templateId = 'pwn-nsjail-echo',
  customName = null,
  customCategory = null,
  customPort = null,
  customFlag = null,
  powDifficultySeconds = 0,
  namespace = 'kctf'
} = {}) {
  const tpl = CHALLENGE_TEMPLATES.find(t => t.id === templateId) || CHALLENGE_TEMPLATES[0];
  const name = (customName || tpl.id).toLowerCase().replace(/[^a-z0-9-]/g, '-');
  // Namespace, category, and pow land in the manifest as raw YAML scalars
  // and label values: validate/sanitize them like the name above instead
  // of interpolating caller text into an applied manifest.
  assertDnsLabel(namespace, 'namespace');
  const category = String(customCategory || tpl.category).toLowerCase().replace(/[^a-z0-9-]/g, '-');
  const powDifficulty = Number(powDifficultySeconds);
  if (!Number.isFinite(powDifficulty) || powDifficulty < 0) {
    throw new Error(`Invalid powDifficultySeconds '${powDifficultySeconds}': expected a non-negative number`);
  }
  const port = customPort ? parseInt(customPort, 10) : tpl.port;
  // No static fallback (R13): a caller who omits customFlag gets a fresh
  // random flag for this manifest, never a published template value.
  const flag = customFlag || generateDynamicFlag('kctf', name);
  const targetPort = tpl.containerConfig?.ports?.[0] || port;
  const containerImage = tpl.image || BUSYBOX_IMAGE;
  const appLabel = `chal-${name}`;

  let commandAndArgs = '';
  if (tpl.containerConfig?.command) {
    const cmdList = JSON.stringify(tpl.containerConfig.command);
    commandAndArgs += `          command: ${cmdList}\n`;
  }
  if (tpl.containerConfig?.args) {
    const argsYaml = tpl.containerConfig.args.map(a => `            - ${JSON.stringify(a)}`).join('\n');
    commandAndArgs += `          args:\n${argsYaml}\n`;
  }

  const envBlock = `          env:
            - name: CTF_FLAG
              value: ${JSON.stringify(flag)}
            - name: CHALLENGE_NAME
              value: ${JSON.stringify(tpl.name || name)}
            - name: CATEGORY
              value: ${JSON.stringify(category)}`;

  return `apiVersion: kctf.dev/v1
kind: Challenge
metadata:
  name: ${name}
  namespace: ${namespace}
  labels:
    app.kubernetes.io/name: ${appLabel}
    kctf.dev/category: ${category}
spec:
  deployed: true
  category: ${category}
  powDifficultySeconds: ${powDifficulty}
  network:
    public: true
    ports:
      - name: chal-port
        port: ${port}
        targetPort: ${targetPort}
        protocol: ${tpl.protocol || 'TCP'}
  podTemplate:
    template:
      spec:
        containers:
          - name: challenge
            image: ${containerImage}
${envBlock}
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ${appLabel}
  namespace: ${namespace}
  labels:
    app.kubernetes.io/name: ${appLabel}
    kctf.dev/challenge: ${name}
    kctf.dev/category: ${category}
spec:
  replicas: 1
  selector:
    matchLabels:
      app.kubernetes.io/name: ${appLabel}
  template:
    metadata:
      labels:
        app.kubernetes.io/name: ${appLabel}
        kctf.dev/challenge: ${name}
    spec:
      containers:
        - name: challenge
          image: ${containerImage}
${commandAndArgs}${envBlock}
          ports:
            - containerPort: ${targetPort}
          resources:
            limits:
              cpu: 500m
              memory: 256Mi
            requests:
              cpu: 50m
              memory: 64Mi
---
apiVersion: v1
kind: Service
metadata:
  name: ${appLabel}
  namespace: ${namespace}
  labels:
    app.kubernetes.io/name: ${appLabel}
    kctf.dev/challenge: ${name}
spec:
  type: ClusterIP
  ports:
    - port: ${port}
      targetPort: ${targetPort}
      name: chal-port
      protocol: ${tpl.protocol || 'TCP'}
  selector:
    app.kubernetes.io/name: ${appLabel}
`;
}

/**
 * Spins up a new challenge into the Kubernetes cluster
 */
export async function spinUpChallenge({
  templateId = 'pwn-nsjail-echo',
  customName = null,
  customCategory = null,
  customPort = null,
  customFlag = null,
  powDifficultySeconds = 0,
  namespace = 'kctf',
  clusterName = 'vigilante-dev',
  provider = null,
  onLog = null
} = {}) {
  const tpl = CHALLENGE_TEMPLATES.find(t => t.id === templateId) || CHALLENGE_TEMPLATES[0];
  const name = (customName || tpl.id).toLowerCase().replace(/[^a-z0-9-]/g, '-');
  const port = customPort ? parseInt(customPort, 10) : tpl.port;
  const flag = customFlag || generateDynamicFlag('kctf', name);

  if (onLog) {
    onLog(`[kctf] Generating manifest for challenge '${name}' (category: ${tpl.category}, port: ${port})...`);
  }

  const manifest = generateChallengeManifest({
    templateId,
    customName: name,
    customCategory: customCategory || tpl.category,
    customPort: port,
    customFlag: flag,
    powDifficultySeconds,
    namespace
  });

  try {
    if (onLog) {
      onLog(`[kctf] Applying Challenge '${name}' into namespace '${namespace}' on cluster '${clusterName}'...`);
    }

    const ctxArgs = await resolveKctfCtxArgs(clusterName, provider);
    await execa('kubectl', [
      ...ctxArgs,
      'apply',
      '-n', namespace,
      '-f', '-'
    ], {
      input: manifest,
      env: getKubeExecutionEnv(),
      timeout: KUBECTL_TIMEOUT_MS
    });

    if (onLog) {
      onLog(`[kctf] Successfully deployed challenge '${name}'! Port: ${port} | Category: ${tpl.category}`);
    }

    // The flag is deliberately NOT returned: it belongs only in the
    // applied cluster manifest (see redactSandboxRecord). A spawn/list
    // response is readable by other teams and by MCP clients.
    return {
      success: true,
      name,
      category: customCategory || tpl.category,
      port,
      powDifficultySeconds,
      namespace,
      clusterName,
      templateId
    };
  } catch (err) {
    logger.error('KCTF:SPINUP', `Failed to deploy challenge ${name}: ${err.message}`);
    if (onLog) {
      onLog(`[kctf] Error spinning up challenge: ${err.message}`);
    }
    return {
      success: false,
      error: err.message,
      name,
      port
    };
  }
}

/**
 * List all active challenges deployed in the cluster namespace
 */
export async function listActiveChallenges({
  namespace = 'kctf',
  clusterName = 'vigilante-dev',
  provider = null,
  domain = 'vigilante.local'
} = {}) {
  const challenges = [];

  // A failed kubectl query must surface as an error, never as the sample
  // templates: dead cluster, wrong context, and a genuinely empty
  // namespace are three different facts, and only the last one is an
  // empty list. The old code swallowed both query failures into empty
  // item lists and then returned templates with 'Template Ready'.
  let queryError = null;

  try {
    const ctxArgs = await resolveKctfCtxArgs(clusterName, provider);
    // 1. Query kctf Challenge CRDs
    const { stdout: chalJson } = await execa('kubectl', [
      ...ctxArgs,
      'get', 'challenges.kctf.dev',
      '-n', namespace,
      '--request-timeout=4s',
      '-o', 'json'
    ], { env: getKubeExecutionEnv(), timeout: KUBECTL_TIMEOUT_MS });

    const parsedChals = JSON.parse(chalJson);

    // 2. Query Pods in namespace
    const { stdout: podJson } = await execa('kubectl', [
      ...ctxArgs,
      'get', 'pods',
      '-n', namespace,
      '--request-timeout=4s',
      '-o', 'json'
    ], { env: getKubeExecutionEnv(), timeout: KUBECTL_TIMEOUT_MS });

    const parsedPods = JSON.parse(podJson);

    // 3. Map challenges
    for (const item of (parsedChals.items || [])) {
      const chalName = item.metadata?.name;
      const category = item.spec?.category || 'misc';
      const deployed = item.spec?.deployed ?? true;
      const powDifficulty = item.spec?.powDifficultySeconds || 0;
      const portObj = item.spec?.network?.ports?.[0] || {};
      const port = portObj.port || 8080;
      const protocol = portObj.protocol || 'TCP';

      // Find matching pod
      const pod = (parsedPods.items || []).find(p =>
        p.metadata?.labels?.['kctf.dev/challenge'] === chalName ||
        p.metadata?.name?.startsWith(`chal-${chalName}`)
      );

      const podPhase = pod?.status?.phase || 'Pending';
      const isReady = pod?.status?.containerStatuses?.every(c => c.ready) || false;
      const restarts = pod?.status?.containerStatuses?.reduce((acc, c) => acc + c.restartCount, 0) || 0;

      const connCommand = category === 'web' || port === 80 || port === 8080 || port === 8081 || port === 8082
        ? `http://${domain}:${port}`
        : `nc ${domain} ${port}`;

      // No flag here: the pod env holds CTF_FLAG/FLAG, and a list response
      // is readable by other teams and by MCP clients. The flag belongs
      // only in the applied cluster manifest (see redactSandboxRecord).
      challenges.push({
        name: chalName,
        category,
        deployed,
        powDifficulty,
        port,
        protocol,
        status: isReady ? 'Ready' : deployed ? podPhase : 'Paused',
        podName: pod?.metadata?.name || null,
        restarts,
        connectionString: connCommand,
        createdAt: item.metadata?.creationTimestamp || new Date().toISOString()
      });
    }
  } catch (err) {
    queryError = err;
    logger.debug('KCTF:LIST', `Failed to query cluster challenges: ${err.message}`);
  }

  if (queryError) {
    throw new Error(`Failed to list challenges in namespace '${namespace}': ${queryError.message}`);
  }

  // A genuinely empty namespace is an empty list — not the sample
  // templates. Callers that want templates use
  // publicChallengeTemplates() (the redacted listing view).
  return challenges;
}

/**
 * Delete a challenge deployment and CRD from the cluster
 */
export async function deleteChallenge({
  challengeName,
  namespace = 'kctf',
  clusterName = 'vigilante-dev',
  provider = null,
  onLog = null
} = {}) {
  if (!challengeName) return { success: false, error: 'Challenge name required' };

  if (onLog) {
    onLog(`[kctf] Deleting challenge '${challengeName}' from namespace '${namespace}'...`);
  }

  try {
    const appLabel = `chal-${challengeName}`;
    const ctxArgs = await resolveKctfCtxArgs(clusterName, provider);

    // 1. Delete Challenge CRD
    await execa('kubectl', [
      'delete', 'challenge.kctf.dev', challengeName,
      '-n', namespace,
      ...ctxArgs,
      '--ignore-not-found=true'
    ], { timeout: KUBECTL_TIMEOUT_MS });

    // 2. Delete Deployment
    await execa('kubectl', [
      'delete', 'deployment', appLabel,
      '-n', namespace,
      ...ctxArgs,
      '--ignore-not-found=true'
    ], { timeout: KUBECTL_TIMEOUT_MS });

    // 3. Delete Service
    await execa('kubectl', [
      'delete', 'service', appLabel,
      '-n', namespace,
      ...ctxArgs,
      '--ignore-not-found=true'
    ], { timeout: KUBECTL_TIMEOUT_MS });

    if (onLog) {
      onLog(`[kctf] Challenge '${challengeName}' and associated resources deleted successfully.`);
    }

    return { success: true, name: challengeName };
  } catch (err) {
    logger.error('KCTF:DELETE', `Error deleting challenge ${challengeName}: ${err.message}`);
    return { success: false, error: err.message };
  }
}

/**
 * Toggles a challenge between deployed (active) and paused (scaled to 0)
 */
export async function toggleChallengeStatus({
  challengeName,
  deployed = true,
  namespace = 'kctf',
  clusterName = 'vigilante-dev',
  provider = null
} = {}) {
  try {
    const ctxArgs = await resolveKctfCtxArgs(clusterName, provider);
    const appLabel = `chal-${challengeName}`;
    const replicas = deployed ? '1' : '0';

    await execa('kubectl', [
      'scale', 'deployment', appLabel,
      `--replicas=${replicas}`,
      '-n', namespace,
      ...ctxArgs
    ], { timeout: KUBECTL_TIMEOUT_MS });

    // A failed patch must fail the toggle: the old `.catch(() => {})`
    // swallowed it and the function still returned success:true while
    // spec.deployed was unchanged. The outer catch now reports it.
    await execa('kubectl', [
      'patch', 'challenge.kctf.dev', challengeName,
      '--type=merge',
      `-p={"spec":{"deployed":${deployed}}}`,
      '-n', namespace,
      ...ctxArgs
    ], { timeout: KUBECTL_TIMEOUT_MS });

    return { success: true, name: challengeName, deployed };
  } catch (err) {
    return { success: false, error: err.message };
  }
}

/**
 * Tests network connectivity to a challenge port (TCP or HTTP)
 */
export async function testChallengeConnection({
  host = '127.0.0.1',
  port = 31337,
  timeoutMs = 2500,
  category = 'pwn'
} = {}) {
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      resolve({ success: false, latencyMs: timeoutMs, message: 'Connection timed out' });
    }, timeoutMs);

    const start = Date.now();
    const socket = new net.Socket();

    socket.setTimeout(timeoutMs);

    socket.connect(port, host, () => {
      clearTimeout(timer);
      const latencyMs = Date.now() - start;
      socket.destroy();
      resolve({
        success: true,
        latencyMs,
        message: `Connected successfully in ${latencyMs}ms (${category.toUpperCase()} port ${port})`
      });
    });

    socket.on('error', (err) => {
      clearTimeout(timer);
      socket.destroy();
      resolve({
        success: false,
        latencyMs: Date.now() - start,
        message: `Connection failed: ${err.message}`
      });
    });

    socket.on('timeout', () => {
      clearTimeout(timer);
      socket.destroy();
      resolve({
        success: false,
        latencyMs: timeoutMs,
        message: 'Socket timeout waiting for response'
      });
    });
  });
}

/**
 * Retrieves recent container log lines from an active challenge pod
 */
export async function getChallengeLogs({
  challengeName,
  namespace = 'kctf',
  clusterName = 'vigilante-dev',
  provider = null,
  lines = 40
} = {}) {
  try {
    const ctxArgs = await resolveKctfCtxArgs(clusterName, provider);
    const { stdout } = await execa('kubectl', [
      ...ctxArgs,
      'logs',
      `-l=kctf.dev/challenge=${challengeName}`,
      '-n', namespace,
      `--tail=${lines}`
    ], { env: getKubeExecutionEnv(), timeout: KUBECTL_TIMEOUT_MS });
    return stdout || '(No logs emitted yet)';
  } catch (err) {
    return `Error fetching logs: ${err.message}`;
  }
}

// ==============================================================================
// Dynamic Ephemeral Sandbox Spawner & Ingress Management
// ==============================================================================

export const MAX_SANDBOXES_PER_TEAM = 3;
export const DEFAULT_SANDBOX_TTL_MINUTES = 45;
export const MAX_SANDBOX_TTL_MINUTES = 120;

/**
 * In-memory sandbox registry for tracking ephemeral team instances.
 * The registry is persisted to ctf-sandboxes.json in the Vigilante config
 * directory so sandboxes spawned by one process (e.g. the CLI) stay visible
 * to the next (the MCP server, a later CLI invocation). The Map remains the
 * live store within a process; it is loaded lazily on first use and written
 * back on every mutation.
 * @type {Map<string, Object>}
 */
export const activeSandboxesRegistry = new Map();

// --- Sandbox registry concurrency -------------------------------------------
// In-process mutex: chains every registry mutation so concurrent spawns,
// reaps, terminates, and TTL extensions in one process cannot interleave
// their check-then-act sections (spawn's quota/dedup checks span the kubectl
// apply await). A rejection never breaks the chain.
let sandboxRegistryMutex = Promise.resolve();
function withSandboxRegistryLock(fn) {
  const result = sandboxRegistryMutex.then(() => fn());
  sandboxRegistryMutex = result.catch(() => {});
  return result;
}

// Cross-process file lock for the registry file itself: the tmp+rename
// persist is atomic, but read-modify-write across processes (a long-lived
// MCP server vs a CLI invocation) can still lose records. The lock is
// advisory and best-effort: a lock older than 30s is treated as stale
// (crashed holder) and removed, and failure to acquire degrades to an
// unlocked persist with a warning rather than failing the operation.
async function acquireRegistryFileLock() {
  const lockFile = `${getCtfSandboxesFile()}.lock`;
  for (let attempt = 0; attempt < 40; attempt++) {
    try {
      const handle = await fs.open(lockFile, 'wx');
      await handle.writeFile(String(process.pid));
      return async () => {
        try { await handle.close(); } catch {}
        try { await fs.unlink(lockFile); } catch {}
      };
    } catch (err) {
      if (err.code !== 'EEXIST') break;
      try {
        const stat = await fs.stat(lockFile);
        if (Date.now() - stat.mtimeMs > 30000) {
          await fs.unlink(lockFile);
          continue;
        }
      } catch {
        // Lock vanished mid-check; retry.
      }
      await new Promise(res => setTimeout(res, 50));
    }
  }
  logger.warn('KCTF:REGISTRY', 'Could not acquire registry file lock; proceeding unlocked');
  return async () => {};
}

// Refresh the in-memory map from disk. The registry file is the durable
// source of truth: a process that has been alive across CLI spawns must
// not persist over records it never saw. On read/parse failure the
// in-memory state is kept.
async function refreshSandboxRegistryFromDisk() {
  try {
    const raw = await fs.readFile(getCtfSandboxesFile(), 'utf8');
    const records = JSON.parse(raw);
    if (Array.isArray(records)) {
      activeSandboxesRegistry.clear();
      for (const rec of records) {
        if (rec && rec.id) activeSandboxesRegistry.set(rec.id, rec);
      }
    }
  } catch {
    // Missing/corrupt file — keep in-memory state.
  }
}

// Run a registry mutation under both locks, refreshing from disk first so
// the mutation applies to the latest durable state, then persisting.
async function withSandboxRegistryMutation(fn) {
  return withSandboxRegistryLock(async () => {
    const release = await acquireRegistryFileLock();
    try {
      await refreshSandboxRegistryFromDisk();
      const result = await fn();
      await persistSandboxRegistry();
      return result;
    } finally {
      await release();
    }
  });
}

// A sandbox counts against quota/dedup only while it is actually live:
// stored status is 'ACTIVE' from spawn until reap/terminate, so an
// expired-but-unreaped record must not block a respawn.
function isSandboxEffectivelyActive(sbx, now = Date.now()) {
  return sbx && sbx.status === 'ACTIVE' && new Date(sbx.expiresAt).getTime() > now;
}

// Team names must map injectively to DNS-safe identifiers. The old strip
// mapping collapsed team-1/team1/team_1 onto one Deployment/Ingress host,
// letting a second team overwrite (and hijack the flag of) the first.
// Normalizing separators to '-' and appending a short hash of the raw id
// keeps names readable while making distinct raw ids distinct.
export function deriveSafeTeamName(teamId) {
  const base = String(teamId)
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48)
    .replace(/-+$/, '');
  const hash = crypto.createHash('sha256').update(String(teamId)).digest('hex').slice(0, 6);
  return `${base || 'team'}-${hash}`;
}

export function deriveSandboxAppName(teamId, challengeId) {
  const safeChal = String(challengeId).toLowerCase().replace(/[^a-z0-9-]/g, '');
  return `${deriveSafeTeamName(teamId)}-${safeChal}`;
}

// Pre-fix records carry no stored appName; their objects were created with
// the old strip derivation, so cleanup must reproduce it exactly.
function legacySandboxAppName(teamId, challengeId) {
  const safeTeam = String(teamId).toLowerCase().replace(/[^a-z0-9]/g, '');
  const safeChal = String(challengeId).toLowerCase().replace(/[^a-z0-9-]/g, '');
  return `${safeTeam}-${safeChal}`;
}

// Resolve the kubectl delete target for a record: stored values first
// (post-fix records), legacy derivation and caller fallbacks otherwise.
// Cleanup must delete what spawn actually created, not what the caller
// happens to pass today.
async function cleanupTargetForRecord(record, { namespace, clusterName, provider } = {}) {
  let kubeContext = record.kubeContext || null;
  if (!kubeContext) {
    // Legacy record with no stored context: resolve from its cluster
    // name (provider-constrained) instead of assuming k3d-.
    const ctxArgs = await resolveKctfCtxArgs(record.clusterName || clusterName, record.provider || provider);
    kubeContext = ctxArgs[ctxArgs.indexOf('--context') + 1];
  }
  return {
    appName: record.appName || legacySandboxAppName(record.teamId, record.challengeId),
    namespace: record.namespace || namespace || 'ctf-sandboxes',
    kubeContext
  };
}

async function deleteSandboxObjects({ appName, namespace, kubeContext }) {
  // Type-qualified names: a comma type list with several names deletes
  // every type x every name, including same-named unrelated objects of
  // other types in the namespace — hence the explicit per-type list.
  await execa('kubectl', [
    'delete',
    `deployment/${appName}`,
    `service/${appName}`,
    `ingress/${appName}-ingress`,
    `networkpolicy/${appName}-netpol`,
    '-n', namespace,
    '--context', kubeContext,
    '--ignore-not-found=true'
  ], { timeout: KUBECTL_TIMEOUT_MS });
}

async function persistSandboxRegistry() {
  try {
    const file = getCtfSandboxesFile();
    await fs.mkdir(path.dirname(file), { recursive: true });
    const tmpFile = `${file}.tmp`;
    // Records carry flags and flag-bearing manifests: 0600 from creation,
    // and chmod before rename so a pre-existing tmp file with looser
    // permissions cannot carry them into place.
    await fs.writeFile(tmpFile, JSON.stringify(Array.from(activeSandboxesRegistry.values()), null, 2), { mode: 0o600 });
    await fs.chmod(tmpFile, 0o600);
    await fs.rename(tmpFile, file);
  } catch (err) {
    logger.warn('KCTF:REGISTRY', `Failed to persist sandbox registry: ${err.message}`);
  }
}

/**
 * Return a copy of a sandbox record with the flag and the flag-bearing
 * manifest removed. API and MCP surfaces must serve this redacted view:
 * the flag belongs only in the applied cluster manifest, never in a
 * list/spawn response that other teams (or unauthenticated callers of
 * the web API) can read.
 */
export function redactSandboxRecord(record) {
  if (!record) return record;
  const { flag, manifest, ...rest } = record;
  return rest;
}

/**
 * Generate a deterministic dynamic HMAC flag for a team on a specific challenge
 * @param {Object} options
 * @param {string} options.teamId
 * @param {string} options.challengeId
 * @param {string} [options.secretKey]
 * @returns {string}
 */
export function deriveTeamHmacFlag({ teamId, challengeId, secretKey }) {
  const hmac = crypto.createHmac('sha256', requireCtfFlagSecret(secretKey));
  hmac.update(`${teamId}:${challengeId}`);
  const digest = hmac.digest('hex').slice(0, 16);
  return `VIGILANTE{${challengeId}_${teamId}_${digest}}`;
}

/**
 * Generate Kubernetes multi-document YAML for an ephemeral team sandbox
 */
export function generateEphemeralSandboxManifest({
  teamId,
  challengeId,
  sandboxId,
  namespace = 'ctf-sandboxes',
  domain = 'vigilante.local',
  flag,
  ttlMinutes = 45,
  targetPort = 8080,
  containerConfig = {}
}) {
  // Every identifier below lands in the manifest as a YAML scalar, label
  // value, or double-quoted env value. Labels and names use the sanitized
  // forms, env values are JSON-escaped, and namespace/domain are
  // validated — caller text must not be able to rewrite the manifest.
  assertDnsLabel(namespace, 'namespace');
  if (!isValidHostname(domain)) {
    throw new Error(`Invalid domain '${domain}': expected a dotted hostname`);
  }
  const safeTeam = deriveSafeTeamName(teamId);
  const safeChal = challengeId.toLowerCase().replace(/[^a-z0-9-]/g, '');
  const safeSandbox = String(sandboxId).toLowerCase().replace(/[^a-z0-9-]/g, '-');
  const appName = deriveSandboxAppName(teamId, challengeId);
  const ingressHost = `${appName}.ctf.${domain}`;
  const expiresAt = new Date(Date.now() + ttlMinutes * 60 * 1000).toISOString();
  const createdAt = new Date().toISOString();

  const image = containerConfig.image || NGINX_IMAGE;
  if (/\s/.test(image)) {
    throw new Error(`Invalid container image '${image}': must not contain whitespace`);
  }
  const containerPort = Number((containerConfig.ports && containerConfig.ports[0]) || 80);
  const servicePort = Number(targetPort);
  if (!Number.isFinite(containerPort) || !Number.isFinite(servicePort)) {
    throw new Error('Invalid port: container and target ports must be numbers');
  }

  return `---
apiVersion: v1
kind: Namespace
metadata:
  name: ${namespace}
  labels:
    vigilante.dev/purpose: ctf-sandboxes
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ${appName}
  namespace: ${namespace}
  labels:
    vigilante.dev/sandbox-id: ${safeSandbox}
    vigilante.dev/team-id: ${safeTeam}
    vigilante.dev/challenge-id: ${safeChal}
    app: ${appName}
  annotations:
    vigilante.dev/created-at: "${createdAt}"
    vigilante.dev/expires-at: "${expiresAt}"
    vigilante.dev/ttl-minutes: ${JSON.stringify(String(ttlMinutes))}
spec:
  replicas: 1
  selector:
    matchLabels:
      app: ${appName}
  template:
    metadata:
      labels:
        app: ${appName}
        vigilante.dev/sandbox-id: ${safeSandbox}
        vigilante.dev/team-id: ${safeTeam}
        vigilante.dev/challenge-id: ${safeChal}
    spec:
      containers:
        - name: challenge
          image: ${image}
          ports:
            - containerPort: ${containerPort}
          resources:
            requests:
              cpu: 50m
              memory: 64Mi
            limits:
              cpu: 250m
              memory: 128Mi
          env:
            - name: FLAG
              value: ${JSON.stringify(flag)}
            - name: TEAM_ID
              value: ${JSON.stringify(teamId)}
            - name: CHALLENGE_ID
              value: ${JSON.stringify(challengeId)}
---
apiVersion: v1
kind: Service
metadata:
  name: ${appName}
  namespace: ${namespace}
  labels:
    app: ${appName}
    vigilante.dev/sandbox-id: ${safeSandbox}
spec:
  type: ClusterIP
  selector:
    app: ${appName}
  ports:
    - name: challenge-port
      port: ${servicePort}
      targetPort: ${containerPort}
      protocol: TCP
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: ${appName}-ingress
  namespace: ${namespace}
  annotations:
    traefik.ingress.kubernetes.io/router.entrypoints: web,websecure
    ingress.kubernetes.io/ssl-redirect: "false"
spec:
  rules:
    - host: ${ingressHost}
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: ${appName}
                port:
                  number: ${servicePort}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: ${appName}-netpol
  namespace: ${namespace}
spec:
  podSelector:
    matchLabels:
      app: ${appName}
  policyTypes:
    - Ingress
    - Egress
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: traefik
      ports:
        - protocol: TCP
          port: ${containerPort}
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
      ports:
        - protocol: UDP
          port: 53
`;
}

/**
 * Spawns an isolated ephemeral per-team sandbox for a challenge with dynamic Ingress & TTL
 * @param {Object} options
 * @param {string} options.teamId
 * @param {string} options.challengeId
 * @param {string} [options.namespace='ctf-sandboxes']
 * @param {number} [options.ttlMinutes]
 * @param {string} [options.domain='vigilante.local']
 * @param {string} [options.secretKey]
 * @param {string} [options.clusterName='vigilante-dev']
 * @param {boolean} [options.mock=false]
 */
export async function spawnEphemeralSandbox({
  teamId,
  challengeId,
  namespace = 'ctf-sandboxes',
  ttlMinutes = DEFAULT_SANDBOX_TTL_MINUTES,
  domain = 'vigilante.local',
  secretKey,
  clusterName = 'vigilante-dev',
  provider = null,
  mock = false
} = {}) {
  if (!teamId || !challengeId) {
    throw new Error('Both teamId and challengeId are required to spawn a sandbox');
  }

  // TTL policy applies at creation, not only on extension (which already
  // clamps): reject non-numeric values and clamp into
  // [1, MAX_SANDBOX_TTL_MINUTES], so a spawn cannot mint a never-expiring
  // or instantly-expired sandbox.
  const ttlValue = Number(ttlMinutes);
  if (!Number.isFinite(ttlValue)) {
    throw new Error(`Invalid ttlMinutes '${ttlMinutes}': expected a number of minutes`);
  }
  const effectiveTtlMinutes = Math.min(MAX_SANDBOX_TTL_MINUTES, Math.max(1, Math.floor(ttlValue)));

  // Everything from the quota check through registration runs under the
  // registry mutation lock: the quota/dedup checks span the kubectl apply
  // await, so without serialization two concurrent spawns both pass.
  return withSandboxRegistryMutation(async () => {
  const now0 = Date.now();
  // 1. Check team concurrency quota (effectively-active only: an
  // expired-but-unreaped record must not block a respawn)
  const existingTeamSandboxes = Array.from(activeSandboxesRegistry.values()).filter(
    s => s.teamId === teamId && isSandboxEffectivelyActive(s, now0)
  );

  if (existingTeamSandboxes.length >= MAX_SANDBOXES_PER_TEAM) {
    throw new Error(
      `Team concurrency limit exceeded: Maximum ${MAX_SANDBOXES_PER_TEAM} active sandboxes allowed per team. Please terminate an active instance before creating a new one.`
    );
  }

  // 2. Check if this team already has an active sandbox for THIS specific challenge
  const alreadyActive = existingTeamSandboxes.find(s => s.challengeId === challengeId);
  if (alreadyActive) {
    return alreadyActive;
  }

  // 3. Resolve challenge template
  const chal = CHALLENGE_TEMPLATES.find(c => c.id === challengeId);
  if (!chal) {
    throw new Error(`Challenge '${challengeId}' not found in catalog`);
  }

  // 4. Derive dynamic HMAC flag
  const dynamicFlag = deriveTeamHmacFlag({ teamId, challengeId, secretKey });

  // 5. Build identifiers & timestamps (shared derivation with the
  // manifest builder, so cleanup deletes exactly what spawn created)
  const appName = deriveSandboxAppName(teamId, challengeId);
  const sandboxId = `sbx-${appName}-${crypto.randomBytes(3).toString('hex')}`;
  const now = Date.now();
  const expiresAt = new Date(now + effectiveTtlMinutes * 60 * 1000).toISOString();
  const host = `${appName}.ctf.${domain}`;
  const connectionUrl = chal.serviceType === 'HTTP' ? `http://${host}` : `nc ${domain} ${chal.port}`;
  const kubeContext = mock ? null : (await resolveKctfCtxArgs(clusterName, provider))[1];

  // 6. Generate Kubernetes manifest
  const manifest = generateEphemeralSandboxManifest({
    teamId,
    challengeId,
    sandboxId,
    namespace,
    domain,
    flag: dynamicFlag,
    ttlMinutes: effectiveTtlMinutes,
    targetPort: chal.port,
    containerConfig: chal.containerConfig
  });

  // 7. Deploy to cluster if not mock
  if (!mock) {
    try {
      await execa('kubectl', [
        'apply',
        '-f', '-',
        '--context', kubeContext
      ], { input: manifest, timeout: KUBECTL_TIMEOUT_MS });
    } catch (err) {
      // A failed apply means nothing was provisioned — fail the spawn
      // instead of registering an ACTIVE sandbox that does not exist.
      throw new Error(`Kubernetes apply failed for sandbox '${sandboxId}': ${err.message}`);
    }
  }

  // 8. Register in active registry (persisted by the mutation helper).
  // appName/clusterName/kubeContext are stored so reap/terminate clean
  // up exactly what spawn created, even if caller arguments differ later
  // or the derivation changes in a future release.
  const sandboxRecord = {
    id: sandboxId,
    teamId,
    challengeId,
    challengeName: chal.name,
    category: chal.category,
    port: chal.port,
    protocol: chal.protocol,
    serviceType: chal.serviceType,
    host,
    connectionUrl,
    flag: dynamicFlag,
    namespace,
    appName,
    clusterName,
    provider,
    kubeContext,
    createdAt: new Date(now).toISOString(),
    expiresAt,
    ttlMinutes: effectiveTtlMinutes,
    status: 'ACTIVE',
    manifest
  };

  activeSandboxesRegistry.set(sandboxId, sandboxRecord);
  logger.info('KCTF:SPAWNER', `Provisioned sandbox '${sandboxId}' for Team '${teamId}' on '${challengeId}' (TTL: ${effectiveTtlMinutes}m)`);

  return sandboxRecord;
  });
}

/**
 * List all active sandboxes, optionally filtered by team
 */
export async function listActiveSandboxes({
  namespace = 'ctf-sandboxes',
  teamId = null,
  clusterName = 'vigilante-dev',
  includeSecrets = false
} = {}) {
  // Read path: refresh from disk under the in-process lock (no file lock
  // needed — persists use tmp+rename, so readers see whole old/new files).
  await withSandboxRegistryLock(() => refreshSandboxRegistryFromDisk());
  const now = Date.now();
  const results = [];

  for (const [id, sbx] of activeSandboxesRegistry.entries()) {
    if (teamId && sbx.teamId !== teamId) continue;

    const remainingMs = new Date(sbx.expiresAt).getTime() - now;
    const remainingMinutes = Math.max(0, Math.round(remainingMs / 60000));
    const isExpired = remainingMs <= 0;

    const entry = {
      ...sbx,
      remainingMinutes,
      status: isExpired ? 'EXPIRED' : sbx.status
    };
    // Flags and flag-bearing manifests are secrets: only callers that
    // explicitly opt in (trusted in-process operator tooling) receive them.
    if (!includeSecrets) {
      delete entry.flag;
      delete entry.manifest;
    }
    results.push(entry);
  }

  return results;
}

/**
 * Extend an active sandbox TTL by additional minutes (up to max TTL)
 * @param {Object} [options]
 * @param {string} [options.sandboxId] - Sandbox to extend; falls back to the
 *   ACTIVE sandbox for teamId + challengeId when omitted
 * @param {string} [options.teamId]
 * @param {string} [options.challengeId]
 * @param {number} [options.additionalMinutes=15]
 * @param {number} [options.maxTtlMinutes=MAX_SANDBOX_TTL_MINUTES]
 */
export async function extendSandboxTtl({
  sandboxId,
  teamId,
  challengeId,
  additionalMinutes = 15,
  maxTtlMinutes = MAX_SANDBOX_TTL_MINUTES
} = {}) {
  const extension = Number(additionalMinutes);
  if (!Number.isFinite(extension) || extension <= 0) {
    throw new Error(`Invalid additionalMinutes '${additionalMinutes}': expected a positive number of minutes`);
  }

  return withSandboxRegistryMutation(async () => {
  let record = null;

  if (sandboxId && activeSandboxesRegistry.has(sandboxId)) {
    record = activeSandboxesRegistry.get(sandboxId);
  } else if (teamId && challengeId) {
    for (const sbx of activeSandboxesRegistry.values()) {
      if (sbx.teamId === teamId && sbx.challengeId === challengeId && sbx.status === 'ACTIVE') {
        record = sbx;
        break;
      }
    }
  }

  if (!record) {
    throw new Error('Active sandbox instance not found');
  }

  const curExpiry = new Date(record.expiresAt).getTime();
  const created = new Date(record.createdAt).getTime();
  const maxExpiry = created + maxTtlMinutes * 60 * 1000;

  // Extend from now when the stored expiry is already past: extending
  // from a past expiry would persist an already-expired sandbox and
  // report success for a record the next reap deletes.
  const baseExpiry = Math.max(Date.now(), curExpiry);
  const newExpiryTime = Math.min(maxExpiry, baseExpiry + extension * 60 * 1000);
  const newTtlMinutes = Math.round((newExpiryTime - created) / 60000);

  record.expiresAt = new Date(newExpiryTime).toISOString();
  record.ttlMinutes = newTtlMinutes;

  logger.info('KCTF:SPAWNER', `Extended TTL for sandbox '${record.id}' to ${record.expiresAt} (Total: ${newTtlMinutes}m)`);

  return {
    success: true,
    sandboxId: record.id,
    expiresAt: record.expiresAt,
    remainingMinutes: Math.max(0, Math.round((newExpiryTime - Date.now()) / 60000)),
    ttlMinutes: newTtlMinutes
  };
  });
}

/**
 * Reap all expired sandboxes and clean up their cluster resources
 */
export async function reapExpiredSandboxes({
  namespace = 'ctf-sandboxes',
  clusterName = 'vigilante-dev',
  provider = null,
  mock = false
} = {}) {
  return withSandboxRegistryMutation(async () => {
  const now = Date.now();
  const reaped = [];

  for (const [id, sbx] of Array.from(activeSandboxesRegistry.entries())) {
    const expiry = new Date(sbx.expiresAt).getTime();
    if (expiry <= now || sbx.status === 'EXPIRED') {
      // Cluster objects first, against the record's own target. Only on
      // success is the record dropped: a failed cleanup leaves the record
      // in place so the next reap retries, instead of orphaning live
      // objects past TTL with no record left to clean them.
      if (!mock) {
        try {
          await deleteSandboxObjects(await cleanupTargetForRecord(sbx, { namespace, clusterName, provider }));
        } catch (err) {
          logger.warn('KCTF:REAPER', `Cleanup failed for sandbox '${id}': ${err.message}; record retained for retry`);
          continue;
        }
      }

      activeSandboxesRegistry.delete(id);
      reaped.push({
        id,
        sandboxId: id,
        teamId: sbx.teamId,
        challengeId: sbx.challengeId,
        expiredAt: sbx.expiresAt,
        reapedAt: new Date(now).toISOString()
      });
      logger.info('KCTF:REAPER', `Reaped expired sandbox '${id}' for team '${sbx.teamId}'`);
    }
  }

  return reaped;
  });
}

/**
 * Terminate a sandbox immediately
 * @param {Object} [options]
 * @param {string} [options.sandboxId] - Terminate by ID; falls back to teamId + challengeId
 * @param {string} [options.teamId]
 * @param {string} [options.challengeId]
 * @param {string} [options.namespace='ctf-sandboxes']
 * @param {string} [options.clusterName='vigilante-dev']
 * @param {boolean} [options.mock=false]
 */
export async function terminateSandbox({
  sandboxId,
  teamId,
  challengeId,
  namespace = 'ctf-sandboxes',
  clusterName = 'vigilante-dev',
  provider = null,
  mock = false
} = {}) {
  return withSandboxRegistryMutation(async () => {
  let targetId = sandboxId;
  let targetRecord = null;

  if (targetId && activeSandboxesRegistry.has(targetId)) {
    targetRecord = activeSandboxesRegistry.get(targetId);
  } else if (teamId && challengeId) {
    for (const [id, sbx] of activeSandboxesRegistry.entries()) {
      if (sbx.teamId === teamId && sbx.challengeId === challengeId) {
        targetId = id;
        targetRecord = sbx;
        break;
      }
    }
  }

  if (!targetRecord) {
    return { success: false, message: 'Sandbox not found' };
  }

  // Cluster cleanup first, against the record's own target. A failed
  // cleanup keeps the record and reports failure — the old behavior
  // deleted the record, swallowed the error, and reported success.
  if (!mock) {
    try {
      await deleteSandboxObjects(await cleanupTargetForRecord(targetRecord, { namespace, clusterName, provider }));
    } catch (err) {
      return { success: false, message: `Cluster cleanup failed for sandbox '${targetId}': ${err.message}; record retained for retry` };
    }
  }

  activeSandboxesRegistry.delete(targetId);
  logger.info('KCTF:SPAWNER', `Terminated sandbox '${targetId}'`);
  return { success: true, sandboxId: targetId };
  });
}
