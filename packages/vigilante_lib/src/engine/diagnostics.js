import { execa } from 'execa';
import { saveTriageBundle } from './evidence.js';
import { logger } from '../utils/logger.js';
import { assertCliTarget } from './config.js';

/**
 * Bounds for every caller-controlled numeric diagnostic parameter. These
 * are MCP-reachable: an unbounded ping count or benchmark request count
 * previously hung the tool/process effectively forever.
 */
const BOUNDS = {
  pingCount: { min: 1, max: 20, label: 'ping count' },
  mtrCount: { min: 1, max: 20, label: 'mtr count' },
  port: { min: 1, max: 65535, label: 'port' },
  requests: { min: 1, max: 1000, label: 'benchmark requests' },
  concurrency: { min: 1, max: 50, label: 'benchmark concurrency' }
};

function assertBoundedInt(value, { min, max, label }) {
  let num;
  if (typeof value === 'number') {
    num = value;
  } else if (typeof value === 'string' && /^\d+$/.test(value.trim())) {
    num = Number(value.trim());
  } else {
    throw new Error(`Invalid ${label} '${value}': must be an integer between ${min} and ${max}`);
  }
  if (!Number.isInteger(num) || num < min || num > max) {
    throw new Error(`Invalid ${label} '${value}': must be an integer between ${min} and ${max}`);
  }
  return num;
}

/**
 * Validate a diagnostic host target. assertCliTarget alone permits
 * `@`, `/`, `#`, `?`, `:` — characters that rewrite the authority/path
 * when interpolated into a URL or an openssl -connect argument (e.g.
 * `expected.example@169.254.169.254/latest/meta-data#`). Reject them;
 * a bare IPv6 literal (colons, no other specials) is the one exception.
 * @returns {{ target: string, urlHost: string, serverName: string }}
 */
function validateHostTarget(host, label = 'host') {
  const raw = host === undefined || host === null || host === '' ? '127.0.0.1' : host;
  if (typeof raw !== 'string') {
    throw new Error(`Invalid ${label} '${host}': must be a hostname or IP address string`);
  }
  const target = assertCliTarget(raw.trim(), label);
  if (/[@/?#\\%]/.test(target)) {
    throw new Error(`Invalid ${label} '${host}': must be a bare hostname or IP address (no userinfo, path, query, or fragment)`);
  }
  const isBracketedIpv6 = /^\[[0-9a-fA-F:]+\]$/.test(target);
  const isBareIpv6 = !isBracketedIpv6 && /^[0-9a-fA-F]*:[0-9a-fA-F:]*$/.test(target) && target.includes('::') || /^[0-9a-fA-F]+(:[0-9a-fA-F]+){2,}$/.test(target);
  if (target.includes(':') && !isBracketedIpv6 && !isBareIpv6) {
    throw new Error(`Invalid ${label} '${host}': must be a bare hostname or IP address (pass the port separately, not embedded in the host)`);
  }
  const serverName = isBracketedIpv6 ? target.slice(1, -1) : target;
  const urlHost = isBareIpv6 ? `[${target}]` : target;
  return { target, urlHost, serverName };
}

function validateHttpPath(path) {
  if (path === undefined || path === null) return '/';
  if (typeof path !== 'string' || !path.startsWith('/') || path.startsWith('//') ||
      /[\s\u0000-\u001f\u007f\\]/.test(path)) {
    throw new Error(`Invalid HTTP path '${path}': must be an absolute path starting with a single '/'`);
  }
  return path;
}

/**
 * Build a probe URL with new URL() from a validated bare host, an
 * explicitly bounded port, and a validated path — never by interpolating
 * raw caller strings into an authority position.
 */
function buildHttpUrl(host, { port = null, isHttps = false, path = '/' } = {}, label = 'host') {
  const { target, urlHost } = validateHostTarget(host, label);
  if (isHttps !== undefined && typeof isHttps !== 'boolean') {
    throw new Error(`Invalid isHttps '${isHttps}': must be a boolean`);
  }
  const effectivePort = port === null || port === undefined
    ? (isHttps ? 443 : 80)
    : assertBoundedInt(port, BOUNDS.port);
  const protocol = isHttps || effectivePort === 443 ? 'https' : 'http';
  const url = new URL(`${protocol}://${urlHost}/`);
  if (url.username || url.password || url.search || url.hash || !url.hostname) {
    throw new Error(`Invalid ${label} '${host}': must be a bare hostname or IP address`);
  }
  url.port = String(effectivePort);
  url.pathname = validateHttpPath(path);
  return { target, url: url.toString(), port: effectivePort, protocol };
}

/**
 * Check if a command binary is available in PATH
 * @param {string} binary
 * @returns {Promise<boolean>}
 */
export async function isBinaryAvailable(binary) {
  if (typeof binary !== 'string' || !/^[A-Za-z0-9._-]+$/.test(binary)) return false;
  try {
    await execa('which', [binary], { timeout: 3000 });
    return true;
  } catch {
    return false;
  }
}

/**
 * Execute ICMP Ping against a host
 * @param {string} host
 * @param {number} [count=4] Bounded to 1..20
 * @returns {Promise<{ success: boolean, output: string, error?: string }>}
 */
export async function runPing(host, count = 4) {
  const { target } = validateHostTarget(host, 'ping target');
  const boundedCount = assertBoundedInt(count, BOUNDS.pingCount);
  logger.info('DIAG:PING', `Executing ping -c ${boundedCount} ${target}`);

  try {
    const { stdout, stderr } = await execa('ping', ['-c', String(boundedCount), '-W', '2', target], {
      timeout: boundedCount * 3000 + 5000
    });
    return {
      success: true,
      command: `ping -c ${boundedCount} ${target}`,
      output: stdout || stderr
    };
  } catch (err) {
    logger.warn('DIAG:PING:ERROR', err.message);
    return {
      success: false,
      command: `ping -c ${boundedCount} ${target}`,
      output: err.stdout || err.message,
      error: err.message
    };
  }
}

/**
 * Execute HTTP Benchmark using ApacheBench (ab) or curl fallback
 * @param {string} host Bare hostname/IP (no userinfo/path/port embedded)
 * @param {Object} [options]
 * @param {number} [options.port] 1..65535
 * @param {boolean} [options.isHttps=false]
 * @param {number} [options.requests=50] 1..1000
 * @param {number} [options.concurrency=5] 1..50
 * @param {string} [options.path='/'] Absolute HTTP path
 * @returns {Promise<{ success: boolean, output: string, tool: string }>}
 */
export async function runBenchmark(host, {
  port = null,
  isHttps = false,
  requests = 50,
  concurrency = 5,
  path = '/'
} = {}) {
  const { url: targetUrl } = buildHttpUrl(host, { port, isHttps, path }, 'benchmark target');
  const boundedRequests = assertBoundedInt(requests, BOUNDS.requests);
  const boundedConcurrency = assertBoundedInt(concurrency, BOUNDS.concurrency);

  const hasAb = await isBinaryAvailable('ab');

  if (hasAb) {
    logger.info('DIAG:AB', `Executing ab -n ${boundedRequests} -c ${boundedConcurrency} ${targetUrl}`);
    try {
      const { stdout } = await execa('ab', [
        '-n', String(boundedRequests),
        '-c', String(boundedConcurrency),
        '-s', '5',
        '-k', targetUrl
      ], { timeout: 60000 });
      return {
        success: true,
        tool: 'ab (ApacheBench)',
        command: `ab -n ${boundedRequests} -c ${boundedConcurrency} -k ${targetUrl}`,
        output: stdout
      };
    } catch (err) {
      return {
        success: false,
        tool: 'ab (ApacheBench)',
        command: `ab -n ${boundedRequests} -c ${boundedConcurrency} -k ${targetUrl}`,
        output: err.stdout || err.message,
        error: err.message
      };
    }
  }

  // Fallback to multiple parallel curl requests
  logger.info('DIAG:BENCH_CURL', `Executing curl benchmark loop against ${targetUrl}`);
  try {
    const startTime = Date.now();
    const curlPromises = [];
    for (let i = 0; i < 10; i++) {
      curlPromises.push(execa('curl', [
        '-s',
        '-o', '/dev/null',
        '-w', 'HTTP %{http_code} | Connect: %{time_connect}s | TTFB: %{time_starttransfer}s | Total: %{time_total}s\n',
        '--connect-timeout', '2',
        '--max-time', '5',
        targetUrl
      ], { timeout: 10000 }));
    }
    const results = await Promise.allSettled(curlPromises);
    const totalTimeMs = Date.now() - startTime;
    const probesSucceeded = results.filter(r => r.status === 'fulfilled').length;
    const probesFailed = results.length - probesSucceeded;
    const lines = [
      `=== HTTP Benchmark Fallback (curl) for ${targetUrl} ===`,
      `Executed 10 concurrent HTTP probes in ${(totalTimeMs / 1000).toFixed(3)}s (${probesSucceeded} succeeded, ${probesFailed} failed)`,
      '',
      ...results.map((r, i) => r.status === 'fulfilled' ? `[Req #${i + 1}] ${r.value.stdout.trim()}` : `[Req #${i + 1}] Failed: ${r.reason.message}`),
      '',
      `Tip: Install 'apache2-utils' (or 'httpd-tools') for full ApacheBench (ab) metrics.`
    ];

    // Honest success: all probes failing is a failed benchmark, not a
    // successful one with failure text in the output.
    return {
      success: probesSucceeded > 0,
      tool: 'curl benchmark fallback',
      command: `curl concurrent benchmark against ${targetUrl}`,
      output: lines.join('\n'),
      probesSucceeded,
      probesFailed,
      ...(probesSucceeded === 0 ? { error: 'All 10 benchmark probes failed' } : {})
    };
  } catch (err) {
    return {
      success: false,
      tool: 'curl',
      command: `curl ${targetUrl}`,
      output: err.message,
      error: err.message
    };
  }
}

/**
 * Execute MTR (My Traceroute) or traceroute against host
 * @param {string} host
 * @param {Object} [options]
 * @param {number} [options.count=4] Report cycles, bounded 1..20
 * @returns {Promise<{ success: boolean, output: string, tool: string }>}
 */
export async function runMtr(host, { count = 4 } = {}) {
  const { target } = validateHostTarget(host, 'mtr target');
  const boundedCount = assertBoundedInt(count, BOUNDS.mtrCount);
  const hasMtr = await isBinaryAvailable('mtr');

  if (hasMtr) {
    logger.info('DIAG:MTR', `Executing mtr --report -c ${boundedCount} ${target}`);
    try {
      const { stdout } = await execa('mtr', ['--report', '-c', String(boundedCount), target], {
        timeout: boundedCount * 5000 + 15000
      });
      // mtr exits 0 with an all-???/100%-loss report for unresolvable or
      // unreachable targets; that is not a successful probe.
      const hopLosses = [...stdout.matchAll(/^\s*\d+\.\|--.*?\s(\d+(?:\.\d+)?)%/gm)]
        .map(m => Number(m[1]));
      const reached = hopLosses.some(loss => loss < 100);
      return {
        success: reached,
        tool: 'mtr',
        command: `mtr --report -c ${boundedCount} ${target}`,
        output: stdout,
        ...(reached ? {} : { error: 'mtr report shows no reached hop (target unresolvable or unreachable)' })
      };
    } catch (err) {
      return {
        success: false,
        tool: 'mtr',
        command: `mtr --report -c ${boundedCount} ${target}`,
        output: err.stdout || err.message,
        error: err.message
      };
    }
  }

  // Fallback to traceroute or tracepath
  const hasTracepath = await isBinaryAvailable('tracepath');
  if (hasTracepath) {
    logger.info('DIAG:TRACEPATH', `Executing tracepath ${target}`);
    try {
      const { stdout } = await execa('tracepath', ['-m', '15', target], { timeout: 30000 });
      // tracepath exits 0 even when every hop is silent; require at
      // least one hop line carrying an address.
      const reached = stdout.split('\n').some(l => /^\s*\d+:/.test(l) && !l.includes('no reply'));
      return {
        success: reached,
        tool: 'tracepath (mtr fallback)',
        command: `tracepath ${target}`,
        output: stdout,
        ...(reached ? {} : { error: 'tracepath shows no reached hop (target unresolvable or unreachable)' })
      };
    } catch (err) {
      return {
        success: false,
        tool: 'tracepath',
        command: `tracepath ${target}`,
        output: err.stdout || err.message,
        error: err.message
      };
    }
  }

  return {
    success: false,
    tool: 'mtr',
    command: `mtr ${target}`,
    output: `Neither 'mtr' nor 'tracepath' found in system PATH. Install via 'sudo apt install mtr' or 'brew install mtr'.`,
    error: 'mtr not installed'
  };
}

/**
 * Execute HTTP Header & TLS Inspector (curl -I)
 * @param {string} host Bare hostname/IP (no userinfo/path/port embedded)
 * @param {Object} [options]
 * @param {number} [options.port] 1..65535
 * @param {boolean} [options.isHttps=false]
 * @param {string} [options.path='/'] Absolute HTTP path
 * @returns {Promise<{ success: boolean, output: string }>}
 */
export async function runCurlHeaders(host, { port = null, isHttps = false, path = '/', insecure = false } = {}) {
  const { url: targetUrl } = buildHttpUrl(host, { port, isHttps, path }, 'curl target');

  const insecureArgs = insecure ? ['-k'] : [];
  logger.info('DIAG:CURL_HEADERS', `Executing curl -I -sS ${insecure ? '-k ' : ''}${targetUrl}`);
  try {
    const { stdout, stderr } = await execa('curl', [
      '-I',
      '-sS',
      ...insecureArgs,
      '--connect-timeout', '3',
      '--max-time', '10',
      targetUrl
    ], { timeout: 15000 });
    return {
      success: true,
      command: `curl -I ${insecure ? '-k ' : ''}${targetUrl}`,
      output: stdout || stderr
    };
  } catch (err) {
    return {
      success: false,
      command: `curl -I ${insecure ? '-k ' : ''}${targetUrl}`,
      output: err.stdout || err.message,
      error: err.message
    };
  }
}

/**
 * Execute DNS resolution & reverse lookup (dig / nslookup)
 * @param {string} host
 * @returns {Promise<{ success: boolean, output: string }>}
 */
export async function runDnsLookup(host) {
  const { target } = validateHostTarget(host, 'dig target');
  const hasDig = await isBinaryAvailable('dig');

  if (hasDig) {
    logger.info('DIAG:DIG', `Executing dig ${target}`);
    try {
      const isIp = /^[\d.]+$/.test(target);
      const digArgs = isIp
        ? ['-x', target, '+noall', '+answer', '+stats', '+time=3', '+tries=1']
        : [target, 'ANY', '+noall', '+answer', '+stats', '+time=3', '+tries=1'];
      const { stdout } = await execa('dig', digArgs, { timeout: 10000 });
      // dig exits 0 on NXDOMAIN/no-answer; an empty answer section is not
      // a successful lookup and must not count as one (e.g. in triage).
      // +stats still prints ';;' comment lines, so count only real
      // answer lines.
      const hasRecords = stdout.split('\n').some(l => l.trim() && !l.trim().startsWith(';;'));
      return {
        success: hasRecords,
        tool: 'dig',
        command: `dig ${digArgs.join(' ')}`,
        output: stdout || 'No DNS records returned for target.',
        ...(hasRecords ? {} : { error: 'No DNS records returned for target' })
      };
    } catch (err) {
      return {
        success: false,
        tool: 'dig',
        command: `dig ${target}`,
        output: err.stdout || err.message,
        error: err.message
      };
    }
  }

  return {
    success: false,
    tool: 'dig',
    command: `dig ${target}`,
    output: `dig utility not found. Install via 'sudo apt install dnsutils' or 'brew install bind'.`,
    error: 'dig not installed'
  };
}

/**
 * Extract full TLS certificate chain and crypto metadata using OpenSSL s_client
 * @param {string} host Bare hostname/IP (no userinfo/path/port embedded)
 * @param {number} [port=443] 1..65535
 * @returns {Promise<{ success: boolean, output: string, command: string }>}
 */
export async function runTlsCertDump(host, port = 443) {
  const { urlHost, serverName } = validateHostTarget(host, 'tls target');
  const boundedPort = assertBoundedInt(port === null || port === undefined ? 443 : port, BOUNDS.port);
  logger.info('DIAG:TLS_CERTS', `Executing openssl s_client -showcerts -connect ${urlHost}:${boundedPort}`);

  try {
    const { stdout, stderr } = await execa('openssl', [
      's_client',
      '-showcerts',
      '-connect', `${urlHost}:${boundedPort}`,
      '-servername', serverName
    ], {
      input: 'Q\n',
      timeout: 10000
    });

    return {
      success: true,
      tool: 'OpenSSL TLS Certificate Chain',
      command: `openssl s_client -showcerts -connect ${urlHost}:${boundedPort} -servername ${serverName}`,
      output: stdout || stderr
    };
  } catch (err) {
    return {
      success: false,
      tool: 'OpenSSL TLS Certificate Chain',
      command: `openssl s_client -showcerts -connect ${urlHost}:${boundedPort}`,
      output: err.stdout || err.message,
      error: err.message
    };
  }
}

/**
 * Query kernel ARP cache and neighbor table for the host
 * @param {string} host
 * @returns {Promise<{ success: boolean, output: string, command: string, entries: Array<string> }>}
 */
export async function runArpNeighLookup(host) {
  const target = host === undefined || host === null ? '' : String(host).trim();
  if (target) validateHostTarget(target, 'arp target');
  logger.info('DIAG:ARP_NEIGH', `Checking kernel neighbor table for ${target}`);

  try {
    const hasIp = await isBinaryAvailable('ip');
    let stdout = '';
    let command = '';

    if (hasIp) {
      command = 'ip neigh show';
      const res = await execa('ip', ['neigh', 'show'], { timeout: 5000 });
      stdout = res.stdout;
    } else {
      command = 'arp -a';
      const res = await execa('arp', ['-a'], { timeout: 5000 });
      stdout = res.stdout;
    }

    const lines = stdout.split('\n').filter(l => l.trim().length > 0);
    const hostMatches = target ? lines.filter(l => l.includes(target)) : lines;

    return {
      success: true,
      tool: 'Kernel ARP & Neighbor Table',
      command,
      output: hostMatches.length > 0
        ? `=== ARP / Neighbor Records for ${target} ===\n` + hostMatches.join('\n')
        : `No direct neighbor/ARP entry cached for ${target}.\n\nFull ARP Table:\n` + stdout,
      entries: hostMatches
    };
  } catch (err) {
    return {
      success: false,
      tool: 'ARP & Neighbor Table',
      command: 'ip neigh show',
      output: err.message,
      error: err.message,
      entries: []
    };
  }
}

/**
 * Run a full forensic Incident Response Triage Bundle for a host and persist to evidence vault
 * @param {string} host Bare hostname/IP (no userinfo/path/port embedded)
 * @param {Object} [options]
 * @param {string} [options.networkCidr='local_net']
 * @param {number} [options.port] 1..65535
 * @param {boolean} [options.isHttps=false]
 * @returns {Promise<{ success: boolean, bundle: Object, saved: Object, durationMs: number }>}
 */
export async function runFullTriageCapture(host, {
  networkCidr = 'local_network',
  port = null,
  isHttps = false
} = {}) {
  const { target } = validateHostTarget(host, 'triage target');
  const boundedPort = port === null || port === undefined
    ? null
    : assertBoundedInt(port, BOUNDS.port);
  if (typeof networkCidr !== 'string' || !networkCidr || /[\u0000-\u001f\u007f]/.test(networkCidr)) {
    throw new Error(`Invalid networkCidr '${networkCidr}': must be a non-empty string`);
  }
  const startTime = Date.now();
  logger.info('DIAG:TRIAGE_ALL', `Running complete IR triage bundle on ${target} (${networkCidr})`);

  // Run all forensic probes concurrently
  const [pingRes, mtrRes, dnsRes, tlsRes, httpRes, arpRes, benchRes] = await Promise.allSettled([
    runPing(target, 4),
    runMtr(target),
    runDnsLookup(target),
    runTlsCertDump(target, boundedPort || 443),
    runCurlHeaders(target, { port: boundedPort, isHttps }),
    runArpNeighLookup(target),
    runBenchmark(target, { port: boundedPort, isHttps, requests: 20, concurrency: 4 })
  ]);

  const settle = (res) => res.status === 'fulfilled'
    ? res.value
    : { success: false, error: res.reason?.message };
  const bundle = {
    metadata: {
      target,
      networkCidr,
      durationMs: Date.now() - startTime,
      collectedAt: new Date().toISOString()
    },
    ping: settle(pingRes),
    mtr: settle(mtrRes),
    dns: settle(dnsRes),
    tls: settle(tlsRes),
    http: settle(httpRes),
    arp: settle(arpRes),
    benchmark: settle(benchRes)
  };

  // Honest success: at least one host-directed probe must have succeeded.
  // The ARP lookup reads the local neighbor table and succeeds even for a
  // dead host, so it does not count toward triage success.
  const hostProbes = [bundle.ping, bundle.mtr, bundle.dns, bundle.tls, bundle.http, bundle.benchmark];
  const probesSucceeded = hostProbes.filter(p => p && p.success === true).length;
  const probesFailed = hostProbes.length - probesSucceeded;
  bundle.metadata.probesSucceeded = probesSucceeded;
  bundle.metadata.probesFailed = probesFailed;

  let saved;
  try {
    saved = await saveTriageBundle(networkCidr, target, bundle);
  } catch (err) {
    saved = { success: false, error: err.message };
  }
  const savedOk = !(saved && saved.success === false);

  return {
    success: probesSucceeded > 0 && savedOk,
    bundle,
    saved,
    probesSucceeded,
    probesFailed,
    durationMs: Date.now() - startTime
  };
}
