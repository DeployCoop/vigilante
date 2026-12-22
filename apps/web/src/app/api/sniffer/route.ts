import { NextResponse } from 'next/server';
import {
  dissectFullPacket,
  filterPacket,
  formatHexDump,
  generateSyntheticPacketStream,
  exportToPcap
} from 'vigilante_lib/engine/sniffer.js';
import path from 'node:path';
import fs from 'node:fs/promises';
import crypto from 'node:crypto';
import { getVigilantePcapDir } from 'vigilante_lib/engine/config.js';
import { authorizeRequest } from '@/lib/authz';
import { publicErrorMessage } from '@/lib/envelope';
import { readJsonBodyWithLimit, clampCount } from '@/lib/request-body';

export const dynamic = 'force-dynamic';

export async function GET(request: Request) {
  const denied = await authorizeRequest(request, 'telemetry:read');
  if (denied) return denied;

  try {
    const { searchParams } = new URL(request.url);

    const filter = (searchParams.get('filter') || '').slice(0, 512);
    // CDE-16: count was unbounded (memory DoS via packet generation).
    const count = clampCount(searchParams.get('count'), 15, 1, 500);

    const buffers = generateSyntheticPacketStream(count);
    const rawPackets = buffers.map((buf: Buffer, idx: number) => {
      const pkt = dissectFullPacket(buf, idx + 1);
      const hexDump = formatHexDump(buf);
      
      // Clean up Buffers for JSON serialization
      return {
        id: pkt.id,
        index: pkt.id,
        timestamp: pkt.timestamp,
        src: pkt.src,
        dst: pkt.dst,
        protocol: pkt.protocol,
        length: pkt.length,
        info: pkt.info,
        ethernet: {
          srcMac: pkt.ethernet?.srcMac,
          dstMac: pkt.ethernet?.dstMac,
          typeName: pkt.ethernet?.typeName
        },
        ip: pkt.ip ? {
          srcIp: pkt.ip.srcIp,
          dstIp: pkt.ip.dstIp,
          protocolName: pkt.ip.protocolName,
          ttl: pkt.ip.ttl
        } : null,
        tcp: pkt.tcp ? {
          srcPort: pkt.tcp.srcPort,
          dstPort: pkt.tcp.dstPort,
          flags: pkt.tcp.flags,
          seqNumber: pkt.tcp.seqNumber,
          ackNumber: pkt.tcp.ackNumber
        } : null,
        udp: pkt.udp ? {
          srcPort: pkt.udp.srcPort,
          dstPort: pkt.udp.dstPort,
          length: pkt.udp.length
        } : null,
        dns: pkt.dns,
        tls: pkt.tls,
        hexDump
      };
    });

    const filtered = filter ? rawPackets.filter((p) => filterPacket(p, filter)) : rawPackets;

    return NextResponse.json({
      success: true,
      packets: filtered,
      totalCount: rawPackets.length,
      // This stream is regenerated from generateSyntheticPacketStream
      // on every poll: mark it honestly (Rule 4) and stamp the
      // generation, so the page can tell a fresh stream from the one
      // its selected packet came from instead of matching by
      // positional id.
      synthetic: true,
      generatedAt: new Date().toISOString()
    });
  } catch (err: unknown) {
    return NextResponse.json(
      {
        success: false,
        error: publicErrorMessage(err),
        packets: []
      },
      { status: 500 }
    );
  }
}

export async function POST(request: Request) {
  const denied = await authorizeRequest(request, 'telemetry:write');
  if (denied) return denied;

  try {
    const parsed = await readJsonBodyWithLimit(request, 65536);
    if (parsed.response) return parsed.response;
    const body = (parsed.body ?? {}) as Record<string, unknown>;
    const count = clampCount(body.count, 20, 1, 500);

    const buffers = generateSyntheticPacketStream(count);
    const packets = buffers.map((buf: Buffer, i: number) => dissectFullPacket(buf, i + 1));
    // CDE-16: unpredictable name in the private (0700) pcap dir, not a
    // guessable /tmp path another local user could pre-create/symlink.
    // Cap note (CDE-17): telemetry:write is kept deliberately — this
    // exports synthetic packets only (no live interface capture), and
    // operator holds telemetry:write but not cluster:write.
    const pcapDir = getVigilantePcapDir();
    await fs.mkdir(pcapDir, { recursive: true, mode: 0o700 });
    await fs.chmod(pcapDir, 0o700).catch(() => {});
    const pcapPath = path.join(pcapDir, `vigilante-capture-${Date.now()}-${crypto.randomBytes(6).toString('hex')}.pcap`);
    const bytes = await exportToPcap(packets, pcapPath);
    await fs.chmod(pcapPath, 0o600).catch(() => {});

    return NextResponse.json({
      success: true,
      synthetic: true,
      pcapPath,
      bytesWritten: bytes,
      packetCount: packets.length
    });
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}
