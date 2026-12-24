import assert from 'node:assert';
import { runPing, runBenchmark, runMtr, runCurlHeaders, runDnsLookup, runTlsCertDump, runFullTriageCapture, isBinaryAvailable } from '../src/engine/diagnostics.js';

async function runTests() {
  console.log('🧪 Testing Host Network Diagnostics Engine (ping, ab, mtr, curl, dig)...');

  // Test 1: Binary detection
  const hasPing = await isBinaryAvailable('ping');
  const hasCurl = await isBinaryAvailable('curl');
  const hasDig = await isBinaryAvailable('dig');
  if (!hasPing) throw new Error('Expected ping binary to be available');
  if (!hasCurl) throw new Error('Expected curl binary to be available');
  console.log(`✔ Test 1 passed: isBinaryAvailable detected system tools (ping: ${hasPing}, curl: ${hasCurl}, dig: ${hasDig}).`);

  // Test 2: ICMP Ping against localhost
  const pingRes = await runPing('127.0.0.1', 2);
  if (!pingRes.success || !pingRes.output.includes('bytes from 127.0.0.1')) {
    throw new Error(`Ping failed or unexpected output: ${JSON.stringify(pingRes)}`);
  }
  console.log('✔ Test 2 passed: runPing executed ping -c 2 127.0.0.1 and measured RTT.');

  // Test 3: HTTP Benchmark against localhost
  const benchRes = await runBenchmark('127.0.0.1', { requests: 5, concurrency: 2 });
  if (!benchRes.success && !benchRes.output) {
    throw new Error(`Benchmark failed completely: ${JSON.stringify(benchRes)}`);
  }
  console.log(`✔ Test 3 passed: runBenchmark executed (${benchRes.tool}).`);

  // Test 4: HTTP Header & TLS Inspector (curl -I)
  const curlRes = await runCurlHeaders('127.0.0.1');
  if (!curlRes.command.includes('curl -I')) {
    throw new Error('Curl command structure incorrect');
  }
  console.log('✔ Test 4 passed: runCurlHeaders executed header inspection command.');

  // Test 5: DNS Resolution (dig)
  const digRes = await runDnsLookup('127.0.0.1');
  if (!digRes.command.includes('dig')) {
    throw new Error('DNS lookup command structure incorrect');
  }
  console.log('✔ Test 5 passed: runDnsLookup executed reverse PTR / DNS resolution.');

  // Test 6: MTR / Trace
  const mtrRes = await runMtr('127.0.0.1');
  if (!mtrRes.command.includes('127.0.0.1')) {
    throw new Error('MTR target incorrect');
  }
  console.log(`✔ Test 6 passed: runMtr executed route trace (${mtrRes.tool}).`);


  // Test 7 (A-4 regression): URL-component injection and unbounded
  // numerics are rejected before any probe runs.
  const injectionHost = 'expected.example@169.254.169.254/latest/meta-data#';
  await assert.rejects(() => runBenchmark(injectionHost), /bare hostname/, 'benchmark host injection must throw');
  await assert.rejects(() => runCurlHeaders(injectionHost), /bare hostname/, 'curl host injection must throw');
  await assert.rejects(() => runTlsCertDump(injectionHost), /bare hostname/, 'tls host injection must throw');
  await assert.rejects(() => runBenchmark('127.0.0.1:2375'), /bare hostname/, 'embedded port in host must throw');
  await assert.rejects(() => runCurlHeaders('127.0.0.1', { port: 70000 }), /Invalid port/);
  await assert.rejects(() => runCurlHeaders('127.0.0.1', { port: 0 }), /Invalid port/);
  await assert.rejects(() => runTlsCertDump('127.0.0.1', 'https'), /Invalid port/);
  await assert.rejects(() => runPing('127.0.0.1', 1000000000), /Invalid ping count/, 'unbounded ping count must throw');
  await assert.rejects(() => runPing('127.0.0.1', 0), /Invalid ping count/);
  await assert.rejects(() => runMtr('127.0.0.1', { count: 9999 }), /Invalid mtr count/);
  await assert.rejects(() => runBenchmark('127.0.0.1', { requests: 100000 }), /Invalid benchmark requests/);
  await assert.rejects(() => runBenchmark('127.0.0.1', { concurrency: 5000 }), /Invalid benchmark concurrency/);
  await assert.rejects(() => runBenchmark('127.0.0.1', { path: 'http://169.254.169.254/' }), /Invalid HTTP path/);
  console.log('✔ Test 7 passed: A-4 host/port/count/request bounds reject injection and unbounded probes.');

  // Test 8 (A-21 regression): a benchmark where every probe fails reports
  // success:false (closed port on loopback; curl fallback or ab either way).
  const deadBench = await runBenchmark('127.0.0.1', { port: 59999, requests: 5, concurrency: 2 });
  if (deadBench.success) throw new Error(`All-failed benchmark must not report success: ${JSON.stringify(deadBench)}`);
  console.log(`✔ Test 8 passed: all-failed benchmark reports success:false (${deadBench.tool}).`);

  // Test 9 (A-21 regression): triage capture where every host-directed
  // probe fails reports success:false. .invalid never resolves (RFC 2606).
  const deadTriage = await runFullTriageCapture('nonexistent.invalid', { networkCidr: '127.0.0.0/8' });
  if (deadTriage.success) throw new Error(`All-failed triage must not report success: probesSucceeded=${deadTriage.probesSucceeded}`);
  if (deadTriage.probesSucceeded !== 0) throw new Error(`Expected 0 succeeded host probes, got ${deadTriage.probesSucceeded}`);
  console.log('✔ Test 9 passed: all-failed triage capture reports success:false with probe counts.');

  console.log('🎉 All Host Network Diagnostics Engine tests passed successfully!');
}

runTests().catch((err) => {
  console.error('✖ Test failed:', err);
  process.exit(1);
});
