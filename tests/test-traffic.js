import assert from 'node:assert';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {
  parseSuricataEve,
  parseSuricataEveFile,
  parseZeekConnLogs,
  parseZeekConnLogsFile,
  summarizeTrafficAlerts,
  replayPcap,
  listPcapRecordings
} from '../src/engine/traffic.js';

async function runTests() {
  console.log('🧪 Testing Traffic & PCAP Replay Engine (Suricata & Zeek)...');

  // Test 1: Parse Suricata Eve NDJSON
  const sampleEve = `
{"timestamp":"2026-09-26T20:00:01.000Z","event_type":"alert","src_ip":"192.168.1.100","src_port":44444,"dest_ip":"10.0.0.5","dest_port":80,"proto":"TCP","alert":{"action":"allowed","gid":1,"signature_id":2000001,"rev":1,"signature":"ET EXPLOIT Apache Struts RCE","category":"Web Application Attack","severity":1}}
{"timestamp":"2026-09-26T20:00:02.000Z","event_type":"alert","src_ip":"192.168.1.100","src_port":44445,"dest_ip":"10.0.0.5","dest_port":443,"proto":"TCP","alert":{"action":"allowed","gid":1,"signature_id":2000002,"rev":1,"signature":"ET SCAN Nmap Scripting Engine Probe","category":"Attempted Information Leak","severity":2}}
{"timestamp":"2026-09-26T20:00:03.000Z","event_type":"dns","src_ip":"10.0.0.5","dest_ip":"1.1.1.1","dns":{"type":"query","rrname":"c2.malicious.io","rrtype":"A","rcode":"NOERROR"}}
{"timestamp":"2026-09-26T20:00:04.000Z","event_type":"http","src_ip":"192.168.1.100","dest_ip":"10.0.0.5","http":{"hostname":"10.0.0.5","url":"/upload.php","http_method":"POST","status":200,"http_user_agent":"curl/8.0"}}
`;

  const parsedEve = parseSuricataEve(sampleEve);
  assert.strictEqual(parsedEve.alerts.length, 2, 'Should parse 2 alerts');
  assert.strictEqual(parsedEve.alerts[0].severity, 'critical', 'Severity 1 maps to critical');
  assert.strictEqual(parsedEve.alerts[1].severity, 'high', 'Severity 2 maps to high');
  assert.strictEqual(parsedEve.dnsEvents.length, 1, 'Should parse 1 DNS query');
  assert.strictEqual(parsedEve.httpEvents.length, 1, 'Should parse 1 HTTP event');
  assert.strictEqual(parsedEve.statistics.severityCounts.critical, 1);
  assert.strictEqual(parsedEve.statistics.severityCounts.high, 1);
  console.log('✔ Test 1 passed: parseSuricataEve parsed NDJSON events, mapped severities, and generated statistics.');

  // Test 2: Parse Zeek TSV / JSON connections
  const sampleZeekTsv = `#separator \\x09
#set_separator	,
#empty_field	(empty)
#unset_field	-
#fields	ts	uid	id.orig_h	id.orig_p	id.resp_h	id.resp_p	proto	service	duration	orig_bytes	resp_bytes	conn_state	local_orig	local_resp	missed_bytes	history	orig_pkts	orig_ip_bytes	resp_pkts	resp_ip_bytes	tunnel_parents
1758920400.000000	CHhAvV3ryKddrqovdl	192.168.1.100	54321	10.0.0.5	4444	tcp	-	0.001	0	0	S0	-	-	0	S	1	60	0	0	-
1758920401.000000	C2x1vV3ryKddrqovdl	192.168.1.100	54322	10.0.0.5	80	tcp	http	0.521	340	1200	SF	-	-	0	ShADadfF	5	540	8	1500	-
`;

  const parsedZeek = parseZeekConnLogs(sampleZeekTsv);
  assert.strictEqual(parsedZeek.totalConnections, 2, 'Should parse 2 Zeek connections');
  assert.strictEqual(parsedZeek.connections[0].srcIp, '192.168.1.100');
  assert.strictEqual(parsedZeek.connections[0].destPort, 4444);
  assert.strictEqual(parsedZeek.connections[0].connState, 'S0');
  assert.strictEqual(parsedZeek.suspiciousConnections.length, 1, 'Connection with S0 / port 4444 should be flagged as suspicious');
  console.log('✔ Test 2 passed: parseZeekConnLogs parsed TSV connections and flagged suspicious states.');

  // Test 3: Summarize traffic alerts
  const summary = summarizeTrafficAlerts({ suricataResult: parsedEve, zeekResult: parsedZeek });
  assert.strictEqual(summary.riskTier, 'CRITICAL', 'Critical alert should produce CRITICAL risk tier');
  assert.strictEqual(summary.score, 95);
  assert.strictEqual(summary.suricata.alertCount, 2);
  assert.strictEqual(summary.zeek.suspiciousCount, 1);
  console.log('✔ Test 3 passed: summarizeTrafficAlerts generated composite threat score and tier.');

  // Test 4: Replay PCAP
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-traffic-test-'));
  const dummyPcap = path.join(tmpDir, 'test-capture.pcap');
  // Minimal valid libpcap global header (magic + version + snaplen):
  // replayPcap validates magic bytes, so a text dummy no longer stages.
  const pcapHeader = Buffer.alloc(24);
  pcapHeader.writeUInt32BE(0xa1b2c3d4, 0);
  pcapHeader.writeUInt16BE(2, 4);
  pcapHeader.writeUInt16BE(4, 6);
  pcapHeader.writeUInt32BE(65535, 16);
  pcapHeader.writeUInt32BE(1, 20);
  await fs.writeFile(dummyPcap, pcapHeader);

  const replayResult = await replayPcap(dummyPcap, { copyToPod: false });
  assert.ok(replayResult.fileName.startsWith('test-capture'), 'staged name derives from source basename');
  assert.strictEqual(replayResult.originalFileName, 'test-capture.pcap');
  assert(replayResult.sizeBytes > 0);
  assert(replayResult.id.startsWith('pcap-'));
  assert.strictEqual(replayResult.evidenceSaved, true);
  assert.strictEqual(replayResult.evidenceError, null);
  console.log(`✔ Test 4 passed: replayPcap staged file in dropzone and recorded evidence ID: ${replayResult.id}.`);

  // Test 5: List staged PCAPs
  const pcaps = await listPcapRecordings();
  assert(Array.isArray(pcaps));
  assert(pcaps.some(p => p.name === replayResult.fileName), 'Should list staged test pcap');
  assert.ok(Array.isArray(pcaps.skipped), 'list reports per-file skips');
  console.log('✔ Test 5 passed: listPcapRecordings successfully listed staged PCAPs.');

  // --- Sweep4 B-43: content is never silently read as a path ---
  const evePath = path.join(tmpDir, 'eve.json');
  await fs.writeFile(evePath, sampleEve);
  const asContent = parseSuricataEve(evePath);
  assert.strictEqual(asContent.alerts.length, 0, 'a path string is parsed as content, not read from disk');
  assert.strictEqual(asContent.parseErrors, 1);
  const fromFile = parseSuricataEveFile(evePath);
  assert.strictEqual(fromFile.alerts.length, 2);
  const fromOption = parseSuricataEve(evePath, { fromFile: true });
  assert.strictEqual(fromOption.alerts.length, 2);
  assert.throws(() => parseSuricataEveFile(path.join(tmpDir, 'missing.json')), /ENOENT/,
    'read failure throws instead of returning empty-clean');
  assert.throws(() => parseSuricataEve(null), TypeError);
  assert.throws(() => parseZeekConnLogs(42), TypeError);

  const withBadLines = parseSuricataEve(`${sampleEve}\nnot json\n{"event_type":"dns","dns":{}}\n[1,2]`);
  assert.strictEqual(withBadLines.parseErrors, 2);
  assert.strictEqual(withBadLines.totalEvents, 5, 'totalEvents counts parsed events only');
  assert.strictEqual(withBadLines.counts.alert, 2);
  assert.strictEqual(withBadLines.truncated, false);

  const capped = parseSuricataEve(sampleEve.repeat(50), { maxLines: 10 });
  assert.strictEqual(capped.truncated, true, 'line cap must be reported');
  const byteCapped = parseZeekConnLogs(sampleZeekTsv.repeat(20), { maxBytes: 200 });
  assert.strictEqual(byteCapped.truncated, true, 'byte cap must be reported');
  console.log('✔ Test 6 passed: parsers separate content/file, cap input, report parseErrors/truncated, throw on read failure.');

  // --- Sweep4 B-44: no data is UNKNOWN, true totals, heuristic label ---
  const noData = summarizeTrafficAlerts({});
  assert.strictEqual(noData.riskTier, 'UNKNOWN');
  assert.strictEqual(noData.score, null);
  assert.strictEqual(summarizeTrafficAlerts().riskTier, 'UNKNOWN');
  assert.strictEqual(summary.heuristic, true);
  const manyAlerts = parseSuricataEve(
    Array.from({ length: 1500 }, () => '{"event_type":"alert","alert":{"severity":3,"signature":"s","category":"c"}}').join('\n')
  );
  assert.strictEqual(manyAlerts.alerts.length, 1000, 'retained alerts capped');
  assert.strictEqual(manyAlerts.statistics.alertCount, 1500, 'true alert total kept');
  assert.strictEqual(manyAlerts.truncated, true);
  const manySummary = summarizeTrafficAlerts({ suricataResult: manyAlerts });
  assert.strictEqual(manySummary.suricata.alertCount, 1500, 'summary uses true total, not capped array');
  assert.strictEqual(manySummary.zeek.connectionCount, null, 'absent Zeek input is null, not 0');
  console.log('✔ Test 7 passed: summarizeTrafficAlerts UNKNOWN/score null with no data, true totals, heuristic labelled.');

  // --- Sweep4 B-65: Zeek JSON/TSV heuristic parity + numeric ports ---
  const zeekJson = [
    JSON.stringify({ ts: 1, uid: 'a', 'id.orig_h': '10.0.0.1', 'id.orig_p': '1234', 'id.resp_h': '10.0.0.2', 'id.resp_p': '4444', proto: 'tcp', service: '-', duration: 0.1, orig_bytes: 10, resp_bytes: 20, conn_state: 'SF' }),
    JSON.stringify({ ts: 2, uid: 'b', 'id.orig_h': '10.0.0.1', 'id.orig_p': 1235, 'id.resp_h': '10.0.0.2', 'id.resp_p': 23, proto: 'tcp', service: '-', duration: 0.1, orig_bytes: 10, resp_bytes: 20, conn_state: 'RSTR' }),
    JSON.stringify({ ts: 3, uid: 'c', 'id.orig_h': '10.0.0.1', 'id.orig_p': 1236, 'id.resp_h': '10.0.0.2', 'id.resp_p': 443, proto: 'tcp', service: 'ssl', duration: 0.1, orig_bytes: 10, resp_bytes: 20, conn_state: 'SF' }),
    'not json'
  ].join('\n');
  const parsedJson = parseZeekConnLogs(zeekJson);
  assert.strictEqual(parsedJson.totalConnections, 3);
  assert.strictEqual(parsedJson.parseErrors, 1);
  assert.strictEqual(parsedJson.connections[0].destPort, 4444, 'string ports coerced to numbers');
  assert.strictEqual(typeof parsedJson.connections[0].srcPort, 'number');
  assert.strictEqual(parsedJson.suspiciousCount, 2, '4444 + RSTR/privileged flagged in JSON');
  const zeekTsvParity = [
    '#separator \\x09',
    '#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\thistory',
    '1\ta\t10.0.0.1\t1234\t10.0.0.2\t4444\ttcp\t-\t0.1\t10\t20\tSF\tS',
    '2\tb\t10.0.0.1\t1235\t10.0.0.2\t23\ttcp\t-\t0.1\t10\t20\tRSTR\tS',
    '3\tc\t10.0.0.1\t1236\t10.0.0.2\t443\ttcp\tssl\t0.1\t10\t20\tSF\tS'
  ].join('\n');
  const parsedTsvParity = parseZeekConnLogs(zeekTsvParity);
  assert.strictEqual(parsedTsvParity.suspiciousCount, parsedJson.suspiciousCount,
    'same log, same suspicious set in TSV and JSON');
  const zeekPath = path.join(tmpDir, 'conn.log');
  await fs.writeFile(zeekPath, zeekTsvParity);
  assert.strictEqual(parseZeekConnLogsFile(zeekPath).totalConnections, 3);
  assert.strictEqual(parseZeekConnLogs(zeekPath).totalConnections, 0,
    'Zeek path string is content, not a silent file read');
  console.log('✔ Test 8 passed: Zeek JSON/TSV suspicious heuristic parity and numeric port coercion.');

  // --- Sweep4 B-45/B-66: replay namespace, unique dest, random id ---
  await assert.rejects(() => replayPcap(dummyPcap, { copyToPod: false, namespace: '-evil' }), /DNS label/);
  await assert.rejects(() => replayPcap(dummyPcap, { copyToPod: false, namespace: 'Bad_NS' }), /DNS label/);
  await assert.rejects(
    () => replayPcap(dummyPcap, { copyToPod: false, namespace: 'other', allowedNamespaces: ['vigilante'] }),
    /allowedNamespaces/
  );
  const replay2 = await replayPcap(dummyPcap, { copyToPod: false });
  assert.notStrictEqual(replay2.id, replayResult.id, 'evidence ids must not collide');
  assert.notStrictEqual(replay2.fileName, replayResult.fileName,
    'second staging must not overwrite the first capture');
  const stagedMode = (await fs.stat(replay2.filePath)).mode & 0o777;
  assert.strictEqual(stagedMode, 0o600);
  console.log('✔ Test 9 passed: replayPcap validates namespace, stages O_EXCL/0600 with unique name and random evidence id.');

  await fs.rm(tmpDir, { recursive: true, force: true });
  console.log('🎉 ALL TRAFFIC ENGINE TESTS PASSED SUCCESSFULLY!\n');
}

runTests().catch(err => {
  console.error('❌ Traffic Engine test failed:', err);
  process.exit(1);
});
