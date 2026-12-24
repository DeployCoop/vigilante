import assert from 'node:assert';
import React from 'react';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {
  dissectEthernetFrame,
  dissectIpPacket,
  dissectTcpSegment,
  dissectUdpDatagram,
  dissectDnsPayload,
  dissectTlsPayload,
  dissectFullPacket,
  filterPacket,
  formatHexDump,
  exportToPcap,
  generateSyntheticPacketStream
} from '../src/engine/sniffer.js';
import { SnifferView } from '../src/ui/SnifferView.js';

async function runTests() {
  console.log('🧪 Testing Terminal Live Packet Sniffer & Protocol Dissector Engine...');

  const syntheticStream = generateSyntheticPacketStream(3);
  assert.strictEqual(syntheticStream.length, 3, 'Must produce 3 synthetic packets');

  // Test 1: Full Packet Dissection - DNS (Packet 0)
  const dnsPkt = dissectFullPacket(syntheticStream[0], 1);
  assert.strictEqual(dnsPkt.index, 1);
  assert.strictEqual(dnsPkt.protocol, 'DNS');
  assert.strictEqual(dnsPkt.layers.ethernet.typeName, 'IPv4');
  assert.strictEqual(dnsPkt.layers.ip.srcIp, '10.0.0.5');
  assert.strictEqual(dnsPkt.layers.ip.dstIp, '8.8.8.8');
  assert.strictEqual(dnsPkt.layers.transport.dstPort, 53);
  assert.strictEqual(dnsPkt.layers.app.queryName, 'api.c2-exfil.com');
  assert.strictEqual(dnsPkt.layers.app.queryType, 'A');
  console.log(`✔ Test 1 passed: Dissected DNS packet (QNAME: ${dnsPkt.layers.app.queryName} on port ${dnsPkt.layers.transport.dstPort}).`);

  // Test 2: Full Packet Dissection - TCP SYN (Packet 1)
  const tcpPkt = dissectFullPacket(syntheticStream[1], 2);
  assert.strictEqual(tcpPkt.protocol, 'TCP');
  assert.strictEqual(tcpPkt.layers.transport.dstPort, 443);
  assert.strictEqual(tcpPkt.layers.transport.flags.SYN, true);
  assert.strictEqual(tcpPkt.layers.transport.flags.ACK, false);
  console.log('✔ Test 2 passed: Dissected TCP SYN packet flags and window size.');

  // Test 3: Full Packet Dissection - TLS Client Hello (Packet 2)
  const tlsPkt = dissectFullPacket(syntheticStream[2], 3);
  assert.strictEqual(tlsPkt.protocol, 'TLS');
  assert.strictEqual(tlsPkt.layers.app.contentType, 'Handshake');
  assert.strictEqual(tlsPkt.layers.app.handshakeType, 'Client Hello');
  assert.strictEqual(tlsPkt.layers.app.sni, 'evil-c2.net');
  console.log(`✔ Test 3 passed: Dissected TLS Client Hello and extracted SNI: ${tlsPkt.layers.app.sni}.`);

  // Test 4: BPF-style Packet Filtering
  assert.strictEqual(filterPacket(dnsPkt, 'dns'), true);
  assert.strictEqual(filterPacket(dnsPkt, 'tcp'), false);
  assert.strictEqual(filterPacket(tcpPkt, 'tcp'), true);
  assert.strictEqual(filterPacket(tlsPkt, 'tls'), true);
  assert.strictEqual(filterPacket(tcpPkt, 'port 443'), true);
  assert.strictEqual(filterPacket(dnsPkt, 'port 443'), false);
  console.log('✔ Test 4 passed: filterPacket evaluated protocol and port filter criteria.');

  // Test 5: Hex Dump Formatting
  const hex = formatHexDump(syntheticStream[0], 64);
  assert.ok(hex.includes('0000'));
  assert.ok(hex.includes('|'));
  console.log('✔ Test 5 passed: formatHexDump produced classic 16-byte offset hex representation.');

  // Test 6: PCAP Export (unique name: export is O_EXCL now)
  const pcapPath = path.join(os.tmpdir(), `test-capture-${Date.now()}-${Math.random().toString(16).slice(2)}.pcap`);
  const bytesWritten = await exportToPcap([dnsPkt, tcpPkt, tlsPkt], pcapPath);
  assert.ok(bytesWritten > 24, 'PCAP file must exceed 24-byte global header');

  const pcapHeader = await fs.readFile(pcapPath);
  // Magic number 0xa1b2c3d4 (big endian)
  assert.strictEqual(pcapHeader.readUInt32BE(0), 0xa1b2c3d4, 'Must contain standard PCAP magic number');
  await fs.unlink(pcapPath);
  console.log(`✔ Test 6 passed: exportToPcap exported valid PCAP stream (${bytesWritten} bytes).`);

  // Test 7: React Ink SnifferView Instantiation
  const elem = React.createElement(SnifferView, { initialPackets: syntheticStream });
  assert.ok(elem, 'SnifferView must instantiate cleanly');
  console.log('✔ Test 7 passed: SnifferView component constructed with React.createElement.');

  // --- Sweep4 B-31: synthetic marking + honest count generation ---
  const stream6 = generateSyntheticPacketStream(6);
  assert.strictEqual(stream6.length, 6, 'generateSyntheticPacketStream(6) must generate 6, not cap at 3');
  assert.strictEqual(stream6.synthetic, true);
  assert.strictEqual(stream6.runner, 'none');
  assert.strictEqual(stream6.truncated, false);
  assert.ok(stream6.every(b => b.synthetic === true && b.runner === 'none'));
  const stream500 = generateSyntheticPacketStream(500);
  assert.strictEqual(stream500.length, 500);
  const streamOver = generateSyntheticPacketStream(9999);
  assert.strictEqual(streamOver.length, 500);
  assert.strictEqual(streamOver.truncated, true, 'cap must be reported, not silent');
  assert.strictEqual(streamOver.requestedCount, 9999);
  // Repeated templates are distinct packets and still dissect.
  assert.ok(!stream6[0].equals(stream6[3]), 'cycled packets must vary');
  const cycledDns = dissectFullPacket(stream6[3], 4);
  assert.strictEqual(cycledDns.protocol, 'DNS');
  assert.strictEqual(cycledDns.synthetic, true, 'synthetic marking propagates through dissection');
  assert.strictEqual(cycledDns.runner, 'none');
  assert.strictEqual(cycledDns.timestampSource, 'dissection');
  assert.strictEqual(cycledDns.captureTimestamp, null);
  console.log('✔ Test 8 passed: synthetic stream marked synthetic/runner none, count generated honestly with reported cap.');

  // --- Sweep4 B-33: filterPacket null-safe on mapped shape + exact match ---
  assert.strictEqual(filterPacket({ protocol: 'DNS', src: '10.0.0.5:54321', dst: '8.8.8.8:53' }, 'tcp'), false);
  assert.strictEqual(filterPacket({ protocol: 'DNS', src: '10.0.0.5:54321', dst: '8.8.8.8:53' }, 'dns'), true);
  assert.strictEqual(filterPacket(null, 'tcp'), false);
  assert.strictEqual(filterPacket(undefined, ''), true);
  assert.strictEqual(filterPacket(tcpPkt, 'port 44'), false, 'port 44 must not match :443');
  assert.strictEqual(filterPacket(tcpPkt, 'port 443'), true);
  assert.strictEqual(filterPacket(dnsPkt, 'host 10.0.0.1'), false, 'host 10.0.0.1 must not match 10.0.0.5/8.8.8.8');
  assert.strictEqual(filterPacket(dnsPkt, 'host 10.0.0.5'), true);
  assert.strictEqual(filterPacket({ src: '10.0.0.10:1234', dst: '1.1.1.1:53', protocol: 'DNS' }, 'host 10.0.0.1'), false);
  assert.strictEqual(filterPacket(dnsPkt, 'ip.src == 10.0.0.5'), true);
  assert.strictEqual(filterPacket(dnsPkt, 'ip.dst == 10.0.0.5'), false);
  console.log('✔ Test 9 passed: filterPacket is null-safe and port/host matching is exact.');

  // --- Sweep4 B-34: header-length validation / fragmentation ---
  const badIhl = Buffer.from(syntheticStream[0]);
  badIhl[14] = 0x40; // IHL 0
  const badIhlPkt = dissectFullPacket(badIhl, 10);
  assert.strictEqual(badIhlPkt.malformed, true);
  assert.strictEqual(badIhlPkt.layers.transport, null, 'malformed IP must not be dissected as UDP/DNS');
  assert.strictEqual(dissectIpPacket(badIhl.subarray(14)).payload.length, 0);

  const badTcpOffset = Buffer.from(syntheticStream[1]);
  badTcpOffset[14 + 20 + 12] = 0x00; // TCP data offset 0
  const badTcpPkt = dissectFullPacket(badTcpOffset, 11);
  assert.strictEqual(badTcpPkt.malformed, true);
  assert.strictEqual(badTcpPkt.layers.transport.payload.length, 0);

  // Ethernet padding beyond IP totalLength is not payload.
  const padded = Buffer.concat([syntheticStream[1], Buffer.alloc(18, 0xee)]);
  const paddedPkt = dissectFullPacket(padded, 12);
  assert.strictEqual(paddedPkt.protocol, 'TCP');
  assert.strictEqual(paddedPkt.layers.transport.payload.length, 0, 'padding must not become TCP payload');

  // Non-first fragment is not dissected as a transport header.
  const fragment = Buffer.from(syntheticStream[1]);
  fragment[14 + 6] = 0x00; fragment[14 + 7] = 0x01; // fragment offset 8 bytes
  const fragPkt = dissectFullPacket(fragment, 13);
  assert.strictEqual(fragPkt.layers.ip.fragmented, true);
  assert.strictEqual(fragPkt.layers.transport, null);
  assert.ok(fragPkt.summary.includes('fragment'));

  // UDP length < 8 and > buffer.
  const badUdp = Buffer.from(syntheticStream[0]);
  badUdp[14 + 20 + 4] = 0x00; badUdp[14 + 20 + 5] = 0x04;
  assert.strictEqual(dissectFullPacket(badUdp, 14).malformed, true);
  const longUdp = Buffer.from(syntheticStream[0]);
  longUdp[14 + 20 + 4] = 0xff; longUdp[14 + 20 + 5] = 0xff;
  const longUdpPkt = dissectFullPacket(longUdp, 15);
  assert.strictEqual(longUdpPkt.malformed, true);
  assert.strictEqual(longUdpPkt.layers.transport.truncated, true);
  console.log('✔ Test 10 passed: IHL/dataOffset/totalLength/UDP-length/fragment validation marks malformed, no misdissection.');

  // --- Sweep4 B-60: DNS compression/truncation, TLS structure, control chars ---
  // DNS question whose QNAME is a compression pointer to offset 12
  // would loop; use a pointer to a name stored after the question:
  // header + pointer(->18) + qtype/qclass + labels at 18.
  const dnsPtr = Buffer.concat([
    Buffer.from([0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0xc0, 0x12, 0x00, 0x1c, 0x00, 0x01]),
    Buffer.from([0x03, 0x61, 0x70, 0x69, 0x00])
  ]);
  const dnsPtrParsed = dissectDnsPayload(dnsPtr);
  assert.strictEqual(dnsPtrParsed.queryName, 'api');
  assert.strictEqual(dnsPtrParsed.queryType, 'AAAA', 'qtype read after pointer, not at pointed-to name');

  const dnsTrunc = dissectDnsPayload(Buffer.from([
    0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x05, 0x61, 0x62
  ]));
  assert.strictEqual(dnsTrunc.queryName, null, 'truncated DNS must not fabricate a name');
  assert.strictEqual(dnsTrunc.queryType, null);
  assert.strictEqual(dnsTrunc.malformed, true);

  // Random bytes starting 16 03 03 must not yield a false SNI.
  const fakeTls = dissectTlsPayload(Buffer.concat([
    Buffer.from([0x16, 0x03, 0x03, 0x00, 0x20, 0x01, 0x00, 0x00, 0x1c]),
    Buffer.alloc(28, 0x00)
  ]));
  assert.strictEqual(fakeTls.sni, null);

  // Control/ANSI bytes in DNS labels are stripped from the summary.
  const evilDns = Buffer.from(syntheticStream[0]);
  evilDns[42 + 12 + 1] = 0x1b; // first QNAME label byte -> ESC
  const evilPkt = dissectFullPacket(evilDns, 16);
  assert.ok(!evilPkt.summary.includes('\u001b'), 'summary must not carry ESC');
  console.log('✔ Test 11 passed: DNS compression followed, truncation honest, TLS SNI structural, summaries sanitized.');

  // --- Sweep4 B-32: exportToPcap wx/0600, rejects missing raw/timestamp ---
  const exportDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-sniffer-test-'));
  const existing = path.join(exportDir, 'existing.pcap');
  await fs.writeFile(existing, 'keep me');
  await assert.rejects(() => exportToPcap([dnsPkt], existing), /EEXIST/);
  assert.strictEqual(await fs.readFile(existing, 'utf8'), 'keep me', 'existing file must not be truncated');

  const symlinkDest = path.join(exportDir, 'link.pcap');
  const symlinkTarget = path.join(exportDir, 'target.pcap');
  await fs.symlink(symlinkTarget, symlinkDest);
  await assert.rejects(() => exportToPcap([dnsPkt], symlinkDest), /EEXIST/);
  await assert.rejects(() => fs.stat(symlinkTarget), /ENOENT/, 'symlink target must not be created/written');

  await assert.rejects(
    () => exportToPcap([{ timestamp: Date.now() }], path.join(exportDir, 'a.pcap')),
    /no raw bytes/
  );
  await assert.rejects(
    () => exportToPcap([{ rawBuffer: syntheticStream[0] }], path.join(exportDir, 'b.pcap')),
    /no valid timestamp/
  );
  await assert.rejects(() => fs.stat(path.join(exportDir, 'a.pcap')), /ENOENT/);

  const details = await exportToPcap([dnsPkt], null, { returnDetails: true });
  assert.ok(details.bytesWritten > 24);
  assert.ok(details.filePath.endsWith('.pcap'));
  assert.strictEqual(details.synthetic, true);
  assert.strictEqual(details.runner, 'none');
  const mode = (await fs.stat(details.filePath)).mode & 0o777;
  assert.strictEqual(mode, 0o600, `exported pcap mode must be 0600 (got ${mode.toString(8)})`);
  await fs.unlink(details.filePath);
  await fs.rm(exportDir, { recursive: true, force: true });
  console.log('✔ Test 12 passed: exportToPcap is O_EXCL/0600, refuses symlink/overwrite and missing raw/timestamp.');

  console.log('🎉 All Terminal Live Packet Sniffer & Protocol Dissector tests passed successfully!');
}

runTests().catch(err => {
  console.error('❌ Sniffer tests failed:', err);
  process.exit(1);
});
