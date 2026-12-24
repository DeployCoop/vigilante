import assert from 'node:assert';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {
  checkNmapInstalled,
  getNmapsDir,
  runNmapScan,
  listSavedNmapScans,
  readSavedScan,
  deleteSavedScan,
  calculateSubnetCidr,
  detectNetworkSubnets,
  SCAN_PROFILES,
  normalizeCustomArgs,
  validateCustomArgs,
  parseNmapReportContent,
  clampScanTimeoutMs,
  NMAP_CUSTOM_ARGS_SPEC,
  MAX_SCAN_OUTPUT_CHARS
} from '../src/engine/nmap.js';
import { ensureVigilanteConfig } from '../src/engine/config.js';

async function runTests() {
  console.log('🧪 Testing Data Collection & Nmap Reconnaissance Engine...');

  const tempXdg = path.join(os.tmpdir(), `vigilante-nmap-test-${Math.random().toString(36).slice(2, 8)}`);
  process.env.XDG_CONFIG_HOME = tempXdg;

  try {
    await ensureVigilanteConfig();

    // Test 1: Nmap binary check
    const check = await checkNmapInstalled();
    if (!check.installed) {
      console.warn('⚠️ Nmap binary not found on test system, skipping live execution test.');
    } else {
      console.log(`✔ Test 1 passed: Nmap binary detected (version: ${check.version}).`);
    }

    // Test 2: Storage path verification
    const nmapsDir = getNmapsDir();
    if (!nmapsDir.endsWith(path.join('vigilante', 'nmaps'))) {
      throw new Error(`Invalid nmaps dir path: ${nmapsDir}`);
    }
    console.log(`✔ Test 2 passed: Nmaps storage directory resolved: ${nmapsDir}`);

    // Test 3: Scan profile definitions
    if (SCAN_PROFILES.length < 6) {
      throw new Error('Expected at least 6 predefined scan profiles including CIDR sweeps');
    }
    console.log(`✔ Test 3 passed: Verified ${SCAN_PROFILES.length} scan profiles (sweep, net-quick, net-service, quick, service, vuln, full, custom).`);

    // Test 4: Subnet CIDR calculation and network detection
    const calcCidr = calculateSubnetCidr('10.46.48.72', '255.255.255.0');
    if (calcCidr !== '10.46.48.0/24') {
      throw new Error(`Expected 10.46.48.0/24, got: ${calcCidr}`);
    }
    const subnets = detectNetworkSubnets();
    if (subnets.length < 3) {
      throw new Error('Expected network subnets to include local interfaces and cluster defaults');
    }
    console.log(`✔ Test 4 passed: calculateSubnetCidr and detectNetworkSubnets found ${subnets.length} CIDR ranges.`);

    // Test 5: Live scan execution against 127.0.0.1
    if (check.installed) {
      const logs = [];
      const scanResult = await runNmapScan({
        target: '127.0.0.1',
        profile: 'quick',
        onLog: (msg) => logs.push(msg)
      });

      if (!scanResult.nmapFilePath || !scanResult.xmlFilePath) {
        throw new Error('Expected nmap and xml output file paths');
      }

      const nmapExists = await fs.access(scanResult.nmapFilePath).then(() => true).catch(() => false);
      const xmlExists = await fs.access(scanResult.xmlFilePath).then(() => true).catch(() => false);

      if (!nmapExists || !xmlExists) {
        throw new Error('Scan result files were not created in $XDG_CONFIG_HOME/vigilante/nmaps/');
      }
      console.log(`✔ Test 5 passed: Executed Nmap scan and saved outputs to ${path.basename(scanResult.nmapFilePath)}`);

      // Test 6: CIDR Network Sweep scan execution (127.0.0.0/30)
      const cidrLogs = [];
      const cidrScan = await runNmapScan({
        target: '127.0.0.0/30',
        profile: 'sweep',
        onLog: (msg) => cidrLogs.push(msg)
      });

      if (!cidrScan.parsed || !cidrScan.parsed.isCidr) {
        throw new Error('Expected CIDR network scan to be parsed with isCidr: true');
      }
      if (cidrScan.parsed.discoveredHosts.length === 0) {
        throw new Error('Expected discovered hosts in 127.0.0.0/30 network sweep');
      }
      console.log(`✔ Test 6 passed: CIDR Network sweep on 127.0.0.0/30 discovered ${cidrScan.parsed.discoveredHosts.length} live hosts.`);

      // Test 7: listSavedNmapScans metadata parsing
      const savedScans = await listSavedNmapScans();
      if (savedScans.length !== 2) {
        throw new Error(`Expected 2 saved scans, found: ${savedScans.length}`);
      }
      const cidrItem = savedScans.find(s => s.isCidr);
      if (!cidrItem || !cidrItem.target || !cidrItem.summary) {
        throw new Error('Saved CIDR scan missing parsed metadata fields');
      }
      console.log(`✔ Test 7 passed: listSavedNmapScans discovered CIDR network map for '${cidrItem.target}' (${cidrItem.summary}).`);

      // Test 8: readSavedScan and deleteSavedScan
      const content = await readSavedScan(cidrItem.filePath);
      if (!content.includes('Nmap scan report') && !content.includes('Starting Nmap')) {
        throw new Error('Nmap report file content missing standard header');
      }

      for (const s of savedScans) {
        await deleteSavedScan(s.filePath);
      }
      const remainingScans = await listSavedNmapScans();
      if (remainingScans.length !== 0) {
        throw new Error('Expected 0 scans after deletion');
      }
      console.log('✔ Test 8 passed: readSavedScan and deleteSavedScan operated cleanly.');
    }

    // Test 9: M-timeouts — a hung nmap is killed at the per-scan timeout
    // (default 10 min; the override here keeps the test fast).
    const fakeBinDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-fake-nmap-'));
    const fakeNmap = path.join(fakeBinDir, 'nmap');
    await fs.writeFile(fakeNmap, '#!/bin/sh\nif [ "$1" = "--version" ]; then echo "Nmap version 7.95"; exit 0; fi\nexec sleep 30\n', 'utf8');
    await fs.chmod(fakeNmap, 0o755);
    const origPath = process.env.PATH;
    process.env.PATH = `${fakeBinDir}:${origPath}`;
    try {
      const start = Date.now();
      let timeoutErr = null;
      try {
        await runNmapScan({ target: '127.0.0.1', profile: 'quick', timeoutMs: 200 });
      } catch (err) {
        timeoutErr = err;
      }
      const elapsedMs = Date.now() - start;
      if (!timeoutErr) throw new Error('runNmapScan against a hung nmap must reject');
      // execa 8 races its timeout rejection against the killed process's own
      // exit rejection, so the same kill surfaces as either "timed out" or
      // "killed with SIGTERM" (flaky 1-in-5 under load). Both prove the timeout
      // killed the subprocess; the elapsed bound below is the real proof.
      if (!/timed out/i.test(timeoutErr.message) && !/killed with SIGTERM/i.test(timeoutErr.message)) throw new Error(`Expected a timeout error, got: ${timeoutErr.message}`);
      if (elapsedMs > 5000) throw new Error(`runNmapScan must abort near timeoutMs, took ${elapsedMs}ms`);
      console.log(`✔ Test 9 passed: hung nmap killed after ~200ms timeout (took ${elapsedMs}ms).`);
    } finally {
      process.env.PATH = origPath;
      await fs.rm(fakeBinDir, { recursive: true, force: true });
    }

    // Test 10: R17 — custom args are normalized (string|array) and
    // allowlisted; anything outside the safe set is refused before a
    // subprocess is spawned.
    assert.deepStrictEqual(normalizeCustomArgs('-sV -Pn'), ['-sV', '-Pn']);
    assert.deepStrictEqual(normalizeCustomArgs(['-sV', '-Pn']), ['-sV', '-Pn']);
    assert.deepStrictEqual(normalizeCustomArgs('  '), []);
    assert.deepStrictEqual(normalizeCustomArgs(null), [], 'null means no custom args');
    assert.deepStrictEqual(normalizeCustomArgs(undefined), [], 'undefined means no custom args');
    assert.throws(() => normalizeCustomArgs(123), /string or an array/);
    for (const ok of [
      ['-sV', '--top-ports', '100'],
      ['-T4'],
      ['-p', '80,443'],
      ['-p', '1-1024'],
      ['--max-retries', '3'],
      ['--host-timeout', '30s'],
      ['-F', '-sS', '-Pn', '-n', '--open', '-O', '--reason']
    ]) {
      assert.doesNotThrow(() => validateCustomArgs(ok, NMAP_CUSTOM_ARGS_SPEC), `Must accept ${JSON.stringify(ok)}`);
    }
    for (const bad of [
      ['--script', 'default'],
      ['-o', 'out.txt'],
      ['-oX', 'out.xml'],
      ['-oA', 'out'],
      ['-iL', 'hosts.txt'],
      ['-iR', '5'],
      ['--script-args', 'x=1'],
      ['192.168.1.1'],
      ['-p', '99999'],
      ['-p', 'abc'],
      ['-p', '0'],
      ['--top-ports', '70000'],
      ['--top-ports', 'abc'],
      ['-T9'],
      ['-T', '4'],
      ['--max-retries', '101'],
      ['--host-timeout', '4000s'],
      ['--host-timeout', 'soon'],
      [123],
      ['-sV; rm -rf /']
    ]) {
      assert.throws(() => validateCustomArgs(bad, NMAP_CUSTOM_ARGS_SPEC), /not allowed|customArgs|Invalid/, `Must reject ${JSON.stringify(bad)}`);
    }
    // Integration: a disallowed vector is refused even with a live binary;
    // an allowed one proceeds to spawn (the fake sleeps, so the timeout
    // error proves it got past validation).
    {
      const fakeBinDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-fake-nmap-custom-'));
      const fakeNmap = path.join(fakeBinDir, 'nmap');
      await fs.writeFile(fakeNmap, '#!/bin/sh\nif [ "$1" = "--version" ]; then echo "Nmap version 7.95"; exit 0; fi\nexec sleep 30\n', 'utf8');
      await fs.chmod(fakeNmap, 0o755);
      const origPath = process.env.PATH;
      process.env.PATH = `${fakeBinDir}:${origPath}`;
      try {
        await assert.rejects(
          runNmapScan({ target: '127.0.0.1', profile: 'custom', customArgs: ['--script', 'default'] }),
          /not allowed/
        );
        let timeoutErr = null;
        try {
          await runNmapScan({ target: '127.0.0.1', profile: 'custom', customArgs: ['-sV'], timeoutMs: 200 });
        } catch (err) {
          timeoutErr = err;
        }
        assert.ok(timeoutErr, 'Allowed custom args must proceed to spawn');
        assert.match(timeoutErr.message, /timed out|killed with SIGTERM/i);
        console.log('✔ Test 10 passed: custom args normalized + allowlisted (--script/-o/-iL/positionals refused; -sV proceeds to spawn).');
      } finally {
        process.env.PATH = origPath;
        await fs.rm(fakeBinDir, { recursive: true, force: true });
      }
    }

    // Test 11: R52 — retained scan output is capped (2MB of stdout becomes
    // a bounded, flagged record).
    {
      const fakeBinDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-fake-nmap-cap-'));
      const fakeNmap = path.join(fakeBinDir, 'nmap');
      await fs.writeFile(fakeNmap, '#!/bin/sh\nif [ "$1" = "--version" ]; then echo "Nmap version 7.95"; exit 0; fi\nwhile [ $# -gt 0 ]; do case "$1" in -oN|-oX) printf "Nmap scan report for 127.0.0.1\\nHost is up.\\nNmap done: 1 IP address (1 host up) scanned in 0.10 seconds\\n" > "$2"; shift 2;; *) shift;; esac; done\nhead -c 2000000 /dev/zero | tr "\\000" "A"; echo\n', 'utf8');
      await fs.chmod(fakeNmap, 0o755);
      const origPath = process.env.PATH;
      process.env.PATH = `${fakeBinDir}:${origPath}`;
      try {
        const scan = await runNmapScan({ target: '127.0.0.1', profile: 'quick', timeoutMs: 30000 });
        assert.strictEqual(scan.outputTruncated, true, 'Output over the cap must be flagged');
        assert.ok(scan.output.length <= MAX_SCAN_OUTPUT_CHARS + 200, `Retained output must be capped, got ${scan.output.length} chars`);
        assert(scan.output.includes('[scan output truncated'), 'Truncation must be noted in the retained output');
        console.log(`✔ Test 11 passed: 2MB of nmap output capped to ${scan.output.length} chars with outputTruncated: true.`);
      } finally {
        process.env.PATH = origPath;
        await fs.rm(fakeBinDir, { recursive: true, force: true });
      }
    }


    // Test 12: B-14 parser honesty — empty/truncated input is incomplete
    // with null totals, isCidr from target/total not filename "_",
    // scanner hostsUp authoritative, down hosts visible.
    {
      const empty = parseNmapReportContent('', 'nmap-127.0.0.1-123.nmap');
      assert.strictEqual(empty.complete, false);
      assert.strictEqual(empty.totalScanned, null);
      assert.strictEqual(empty.hostsUp, null);
      assert.match(empty.summary, /Incomplete/);
      const trunc = parseNmapReportContent('Nmap scan report for 10.0.0.5\nHost is up (0.001s latency).\n80/tcp open http\n', 'nmap-10.0.0.5-123.nmap');
      assert.strictEqual(trunc.complete, false);
      assert.strictEqual(trunc.isCidr, false);
      assert.strictEqual(trunc.discoveredHostsCount, 1);
      const single = parseNmapReportContent('Nmap scan report for host (127.0.0.1)\nHost is up.\nNmap done: 1 IP address (1 host up) scanned in 0.10 seconds\n', 'nmap-fe80__1-1234567890.nmap');
      assert.strictEqual(single.complete, true);
      assert.strictEqual(single.isCidr, false, 'underscore in filename must not imply CIDR');
      const cidr = parseNmapReportContent('Nmap scan report for 10.0.1.1\nHost is up.\nNmap scan report for 10.0.1.2\nNote: Host seems down.\nNmap done: 256 IP addresses (1 host up) scanned in 2.00 seconds\n', 'nmap-10.0.1.0_24-1234567890.nmap');
      assert.strictEqual(cidr.isCidr, true);
      assert.strictEqual(cidr.hostsUp, 1, 'scanner count authoritative');
      assert.strictEqual(cidr.hosts.length, 2, 'down host must not vanish');
      assert.strictEqual(cidr.hosts[1].state, 'down');
      console.log('✔ Test 12 passed: B-14 incomplete/null totals, isCidr, authoritative counts, down hosts.');
    }

    // Test 13: B-12 unknown profile throws; B-23 timeout clamp;
    // B-56c hardcoded subnets marked synthetic/not-detected.
    {
      await assert.rejects(runNmapScan({ target: '127.0.0.1', profile: 'bogus' }), /Unknown nmap scan profile/);
      assert.strictEqual(clampScanTimeoutMs(0), 50);
      assert.strictEqual(clampScanTimeoutMs(NaN), 600000);
      assert.strictEqual(clampScanTimeoutMs(10 ** 12), 3600000);
      assert.strictEqual(clampScanTimeoutMs(200), 200);
      const subs = detectNetworkSubnets();
      const hardcoded = subs.filter((x) => x.source === 'hardcoded-default');
      assert.ok(hardcoded.length >= 1 && hardcoded.every((x) => x.synthetic === true && x.detected === false && /not detected/i.test(x.label)));
      console.log('✔ Test 13 passed: unknown profile throws, timeout clamped, hardcoded subnets labelled.');
    }

    // Test 14: B-16 symlink escape refused; B-21 listing caps + skipped.
    {
      const { getVigilanteNmapsDir } = await import('../src/engine/config.js');
      const dir = getVigilanteNmapsDir();
      const outside = path.join(os.tmpdir(), `vigilante-outside-${Date.now()}.txt`);
      await fs.writeFile(outside, 'SECRET-OUTSIDE', 'utf8');
      const link = path.join(dir, 'nmap-link-1.nmap');
      await fs.symlink(outside, link).catch(() => {});
      await assert.rejects(readSavedScan(link), /symlink|escapes/);
      for (let i = 0; i < 3; i++) {
        await fs.writeFile(path.join(dir, `nmap-cap-${i}.nmap`), 'Nmap done: 1 IP address (0 hosts up) scanned in 0.10 seconds\n', 'utf8');
      }
      const capped = await listSavedNmapScans({ limit: 2 });
      assert.strictEqual(capped.length, 2);
      assert.ok(Array.isArray(capped.skipped) && capped.skipped.length >= 1, 'skipped must be reported');
      assert.ok(capped.skipped.some((x) => /symlink|limit/.test(x.error)));
      assert.strictEqual(capped[0].complete, true);
      await fs.unlink(link).catch(() => {});
      await fs.unlink(outside).catch(() => {});
      console.log('✔ Test 14 passed: symlink escape refused, listing capped with skipped[] reporting.');
    }

    console.log('🎉 All Data Collection & Nmap tests passed successfully!');
  } finally {
    try {
      await fs.rm(tempXdg, { recursive: true, force: true });
    } catch {
      // Ignore cleanup
    }
  }
}

runTests().catch((err) => {
  console.error('✖ Test failed:', err);
  process.exit(1);
});
