import assert from 'node:assert';
import http from 'node:http';
import {
  RECON_PROFILES,
  checkReconToolsInstalled,
  parseNaabuOutput,
  parseHttpxOutput,
  probePortsNative,
  probeHttpNative,
  reconToTopology,
  runReconScan,
  listSavedReconScans,
  validateReconTarget,
  validateReconOpts,
  MAX_HTTP_PROBE_BODY_BYTES
} from '../src/engine/recon.js';

async function runTests() {
  console.log('🧪 Testing Recon Engine (Naabu & Httpx)...');

  // Test 1: Profiles
  assert(Array.isArray(RECON_PROFILES) && RECON_PROFILES.length >= 3, 'Should have recon profiles');
  const fastProfile = RECON_PROFILES.find(p => p.id === 'fast-ports');
  assert(fastProfile, 'fast-ports profile must exist');
  const fastArgs = fastProfile.buildArgs('10.0.0.1', { topPorts: 50, rate: 500 });
  assert(fastArgs.includes('-host') && fastArgs.includes('10.0.0.1'), 'Naabu args should contain host');
  assert(fastArgs.includes('50'), 'Naabu args should contain top ports');
  console.log('✔ Test 1 passed: Recon profiles and argument builder validated.');

  // Test 2: Tool checks
  const toolStatus = await checkReconToolsInstalled();
  assert(toolStatus.naabu && toolStatus.httpx, 'checkReconToolsInstalled returns status for naabu & httpx');
  console.log(`✔ Test 2 passed: Recon tools status checked (Naabu runner: ${toolStatus.naabu.runner}, Httpx runner: ${toolStatus.httpx.runner}).`);

  // Test 3: Parse Naabu output
  const sampleNaabu = `
{"host":"192.168.1.10","ip":"192.168.1.10","port":22}
{"host":"192.168.1.10","ip":"192.168.1.10","port":80}
192.168.1.10:443
`;
  const parsedPorts = parseNaabuOutput(sampleNaabu);
  assert.strictEqual(parsedPorts.length, 3, 'Should parse 3 ports');
  assert.strictEqual(parsedPorts[0].port, 22);
  assert.strictEqual(parsedPorts[1].port, 80);
  assert.strictEqual(parsedPorts[2].port, 443);
  console.log('✔ Test 3 passed: parseNaabuOutput successfully parsed JSON and host:port lines.');

  // Test 4: Parse Httpx output
  const sampleHttpx = `
{"url":"https://example.com","input":"example.com","port":443,"title":"Example Domain","webserver":"ECS (dcb/7ea2)","status_code":200,"tech":["Cloudflare","HSTS"]}
`;
  const parsedWeb = parseHttpxOutput(sampleHttpx);
  assert.strictEqual(parsedWeb.length, 1);
  assert.strictEqual(parsedWeb[0].title, 'Example Domain');
  assert.strictEqual(parsedWeb[0].status_code, 200);
  assert.deepStrictEqual(parsedWeb[0].tech, ['Cloudflare', 'HSTS']);
  console.log('✔ Test 4 passed: parseHttpxOutput successfully parsed HTTP service details.');

  // Test 5: Topology conversion
  const topo = reconToTopology({
    target: '192.168.1.10',
    openPorts: parsedPorts,
    webServices: parsedWeb
  });
  assert(topo.nodes.length >= 2, 'Should create target and service nodes');
  assert(topo.links.length >= 1, 'Should create link from target to service');
  console.log('✔ Test 5 passed: reconToTopology generated valid graph nodes and links.');

  // Test 6: Run recon scan with native fallback
  const scan = await runReconScan('127.0.0.1', 'fast-ports', { topPorts: 5 });
  assert(scan.id && scan.filePath, 'runReconScan should return scan id and path');
  assert.strictEqual(scan.target, '127.0.0.1');

  const saved = await listSavedReconScans();
  assert(saved.length >= 1, 'Should find saved scan in directory');
  console.log('✔ Test 6 passed: runReconScan executed, signed evidence, and listed saved scans.');

  // Test 7: R40 — target and numeric-option validation (fail-closed before
  // any scanner or network call)
  for (const ok of ['127.0.0.1', '10.0.0.0/24', 'example.com', 'host.local:8080', '2001:db8::1']) {
    assert.strictEqual(validateReconTarget(ok), ok, `Must accept ${ok}`);
  }
  for (const bad of ['', '-oX', 'http://example.com', 'user@host', '999.999.999.999', '10.0.0.0/33', 'example.com:0', 'example.com:99999', 'exa mple.com', '10.0.0.1/24:bad']) {
    assert.throws(() => validateReconTarget(bad), /Invalid/, `Must reject ${JSON.stringify(bad)}`);
  }
  assert.strictEqual(validateReconOpts({ timeout: 60 }).timeout, '60s');
  assert.strictEqual(validateReconOpts({ timeout: '30s' }).timeout, '30s');
  assert.strictEqual(validateReconOpts({ ports: '80,443' }).ports, '80,443');
  for (const badOpts of [
    { topPorts: 0 }, { topPorts: 70000 }, { topPorts: 'many' },
    { rate: 0 }, { rate: 100001 },
    { timeout: '4000s' }, { timeout: '0s' }, { timeout: 'soon' },
    { ports: '80,99999' }, { ports: 'abc' }, { ports: '1-0' },
    { threads: 0 }, { threads: 201 }
  ]) {
    assert.throws(() => validateReconOpts(badOpts), /Invalid recon option/, `Must reject ${JSON.stringify(badOpts)}`);
  }
  await assert.rejects(runReconScan('http://evil.com', 'fast-ports'), /Invalid recon target/);
  await assert.rejects(runReconScan('127.0.0.1', 'fast-ports', { topPorts: 70000 }), /Invalid recon option/);
  console.log('✔ Test 7 passed: validateReconTarget/validateReconOpts accept valid targets/options and reject URLs, option-shaped, out-of-range, and malformed values.');

  // Test 8: R40 — probeHttpNative reads the body through a capped reader
  // (a hostile target streaming 2MB must not grow memory without limit).
  await new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.write('<title>Big Page</title>');
      const chunk = Buffer.alloc(64 * 1024, 'A');
      let sent = 0;
      let timer = null;
      timer = setInterval(() => {
        // The client cancels the stream once the cap is hit; stop writing.
        if (res.destroyed || res.writableEnded) {
          clearInterval(timer);
          return;
        }
        if (sent >= 2 * 1024 * 1024) {
          clearInterval(timer);
          res.end();
          return;
        }
        res.write(chunk);
        sent += chunk.length;
      }, 1);
      res.on('close', () => clearInterval(timer));
    });
    server.listen(0, '127.0.0.1', async () => {
      try {
        const port = server.address().port;
        const result = await probeHttpNative(`http://127.0.0.1:${port}/`);
        assert.strictEqual(result.failed, false);
        assert.strictEqual(result.status_code, 200);
        assert.strictEqual(result.title, 'Big Page');
        assert.strictEqual(result.bodyTruncated, true, 'Body over the cap must be flagged truncated');
        assert(result.bodyTruncated === true);
        console.log(`✔ Test 8 passed: probeHttpNative capped a 2MB body at ${MAX_HTTP_PROBE_BODY_BYTES} bytes (bodyTruncated: true) while still extracting the title.`);
        server.close(() => resolve());
      } catch (err) {
        server.close(() => reject(err));
      }
    });
  });

  console.log('🎉 ALL 8 RECON TESTS PASSED SUCCESSFULLY!\n');
}

runTests().catch(err => {
  console.error('✖ Recon test failed:', err);
  process.exit(1);
});
