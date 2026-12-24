import { execa } from 'execa';
import fs from 'node:fs/promises';
import { constants as fsConstants } from 'node:fs';
import path from 'node:path';

/**
 * Prerequisite probes are bounded (B-22): every command runs with a
 * timeout (default 5s), readiness requires a successful probe (a stale
 * kubeconfig file proves nothing), unknown tool ids fail closed, and
 * the provider is validated against an enum (B-55). Install hints point
 * at package managers / checksummed release binaries, never curl|bash.
 */
export const PREREQ_PROBE_TIMEOUT_MS = 5000;
const MIN_TIMEOUT_MS = 100;
const MAX_TIMEOUT_MS = 30000;
export const PREREQ_PROVIDERS = Object.freeze(['k3d', 'k3s', 'all']);

export const REQUIRED_TOOLS = Object.freeze([
  {
    id: 'docker',
    name: 'Docker Engine',
    command: 'docker',
    docUrl: 'https://docs.docker.com/get-docker/',
    installHint: 'Install Docker Engine from your OS package manager or the official Docker packages, then ensure the daemon is running (e.g. systemctl start docker).'
  },
  {
    id: 'k3d',
    name: 'k3d (K3s in Docker)',
    command: 'k3d',
    docUrl: 'https://k3d.io/#installation',
    installHint: 'Install k3d via a package manager (e.g. brew install k3d) or download the release binary from GitHub and verify its published checksum before installing.'
  },
  {
    id: 'k3s',
    name: 'k3s (Lightweight Kubernetes)',
    command: 'k3s',
    docUrl: 'https://k3s.io/',
    installHint: 'Install k3s from your distribution packages or the official release binary, verifying the published checksum/signature first; see https://docs.k3s.io/installation'
  },
  {
    id: 'mkcert',
    name: 'mkcert (Local CA & TLS)',
    command: 'mkcert',
    docUrl: 'https://github.com/FiloSottile/mkcert#installation',
    installHint: 'Install mkcert via a package manager (e.g. brew install mkcert, or apt install mkcert libnss3-tools).'
  },
  {
    id: 'kubectl',
    name: 'kubectl (Kubernetes CLI)',
    command: 'kubectl',
    docUrl: 'https://kubernetes.io/docs/tasks/tools/',
    installHint: 'Install kubectl via your OS package manager or the official Kubernetes packages; verify checksums for manual downloads.'
  },
  {
    id: 'helm',
    name: 'Helm 3 (Package Manager)',
    command: 'helm',
    docUrl: 'https://helm.sh/docs/intro/install/',
    installHint: 'Install Helm via a package manager (e.g. brew install helm, or the official Helm apt/yum repository); verify checksums for manual downloads.'
  }
].map(tool => Object.freeze(tool)));

const KNOWN_TOOLS = new Map(REQUIRED_TOOLS.map(tool => [tool.id, tool]));

function validateTimeoutMs(timeoutMs) {
  const value = timeoutMs ?? PREREQ_PROBE_TIMEOUT_MS;
  if (typeof value !== 'number' || !Number.isFinite(value) || value < MIN_TIMEOUT_MS || value > MAX_TIMEOUT_MS) {
    throw new RangeError(`timeoutMs must be a finite number between ${MIN_TIMEOUT_MS} and ${MAX_TIMEOUT_MS}, got ${timeoutMs}`);
  }
  return value;
}

/** Bounded PATH lookup (no unbounded `which` subprocess). */
async function commandOnPath(command) {
  const extensions = process.platform === 'win32'
    ? (process.env.PATHEXT || '.EXE;.CMD;.BAT;.COM').split(';').map(e => e.toLowerCase())
    : [''];
  for (const dir of (process.env.PATH || '').split(path.delimiter)) {
    if (!dir) continue;
    for (const ext of extensions) {
      try {
        await fs.access(path.join(dir, command + ext), fsConstants.X_OK);
        return true;
      } catch {
        // not in this dir
      }
    }
  }
  return false;
}

async function probe(command, args, timeoutMs) {
  const { stdout } = await execa(command, args, { timeout: timeoutMs });
  return stdout;
}

/**
 * Check if a single prerequisite tool is installed and operational.
 * Unknown ids (or a command that does not match the canonical tool)
 * fail closed without probing anything.
 * @param {Object} tool Entry from REQUIRED_TOOLS
 * @param {Object} [options] { timeoutMs } per-command probe timeout
 */
export async function checkTool(tool, options = {}) {
  const timeoutMs = validateTimeoutMs(options?.timeoutMs);
  const known = tool && typeof tool === 'object' ? KNOWN_TOOLS.get(tool.id) : undefined;
  if (!known || tool.command !== known.command) {
    return {
      ...(tool && typeof tool === 'object' ? tool : {}),
      installed: false,
      ready: false,
      version: null,
      error: `Unknown prerequisite tool '${tool?.id ?? '(none)'}'; refusing to probe an unrecognized command.`
    };
  }

  if (!(await commandOnPath(known.command))) {
    return {
      ...known,
      installed: false,
      ready: false,
      version: null,
      error: `Command '${known.command}' not found in PATH.`
    };
  }

  try {
    let version = '';
    switch (known.id) {
      case 'docker': {
        version = (await probe('docker', ['--version'], timeoutMs)).trim();
        try {
          await probe('docker', ['info'], timeoutMs);
        } catch {
          return {
            ...known,
            installed: true,
            ready: false,
            version: version || null,
            error: 'Docker binary is installed, but the Docker daemon is not responding. Please start Docker.'
          };
        }
        break;
      }
      case 'k3d': {
        const stdout = await probe('k3d', ['version'], timeoutMs);
        const firstLine = stdout.split('\n')[0].trim();
        version = firstLine.replace('k3d version ', 'v') || stdout.trim();
        break;
      }
      case 'mkcert': {
        version = (await probe('mkcert', ['-version'], timeoutMs)).trim();
        break;
      }
      case 'kubectl': {
        const stdout = await probe('kubectl', ['version', '--client', '--output=json'], timeoutMs);
        try {
          version = JSON.parse(stdout).clientVersion?.gitVersion || '';
        } catch {
          version = '';
        }
        if (!version) version = stdout.split('\n')[0].trim();
        break;
      }
      case 'helm': {
        version = (await probe('helm', ['version', '--short'], timeoutMs)).trim();
        break;
      }
      case 'k3s': {
        // Readiness requires the binary to answer; a leftover
        // /etc/rancher/k3s/k3s.yaml from a removed cluster is not proof.
        const stdout = await probe('k3s', ['--version'], timeoutMs);
        version = stdout.split('\n')[0].trim();
        break;
      }
      default:
        // Unreachable: unknown ids returned above. Fail closed anyway.
        return { ...known, installed: false, ready: false, version: null, error: `No probe defined for '${known.id}'.` };
    }

    if (!version) {
      return {
        ...known,
        installed: true,
        ready: false,
        version: null,
        error: `'${known.command}' probe succeeded but returned no version output.`
      };
    }
    return { ...known, installed: true, ready: true, version, error: null };
  } catch (err) {
    const timedOut = err.timedOut || /timed out/i.test(err.message || '');
    return {
      ...known,
      installed: true,
      ready: false,
      version: null,
      error: timedOut
        ? `'${known.command}' probe timed out after ${timeoutMs}ms.`
        : err.message
    };
  }
}

/**
 * Check all prerequisites with optional provider filtering (k3d vs k3s).
 * @param {Object} [options]
 * @param {string} [options.provider='k3d'] - 'k3d' | 'k3s' | 'all'
 * @param {number} [options.timeoutMs] - per-command probe timeout
 */
export async function checkPrereqs(options = {}) {
  const provider = options.provider ?? 'k3d';
  if (!PREREQ_PROVIDERS.includes(provider)) {
    throw new Error(`Invalid provider '${provider}': expected one of ${PREREQ_PROVIDERS.join(', ')}`);
  }
  const timeoutMs = validateTimeoutMs(options.timeoutMs);
  const toolsToCheck = REQUIRED_TOOLS.filter(tool => {
    if (provider === 'k3s') return tool.id !== 'docker' && tool.id !== 'k3d';
    if (provider === 'k3d') return tool.id !== 'k3s';
    return true;
  });

  const results = await Promise.all(toolsToCheck.map(tool => checkTool(tool, { timeoutMs })));
  return {
    ready: results.every(r => r.ready),
    provider,
    tools: results,
    missing: results.filter(r => !r.ready)
  };
}
