import { NextResponse } from 'next/server';
import {
  dissectFullPacket,
  filterPacket,
  formatHexDump,
  generateSyntheticPacketStream,
  exportToPcap
} from 'vigilante_lib/engine/sniffer.js';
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
    const dissected = buffers.map((buf: Buffer, idx: number) => ({
      pkt: dissectFullPacket(buf, idx + 1),
      hexDump: formatHexDump(buf)
    }));
    const filtered = filter
      ? dissected.filter(({ pkt }) => filterPacket(pkt, filter))
      : dissected;
    const packets = filtered.map(({ pkt, hexDump }) => {
      const eth = pkt.layers.ethernet;
      const ip = pkt.layers.ip;
      const transport = pkt.layers.transport;
      const isTcp = ip?.protocol === 6;
      const isUdp = ip?.protocol === 17;
      return {
        id: pkt.index,
        index: pkt.index,
        timestamp: pkt.timestamp,
        timestampSource: pkt.timestampSource,
        src: pkt.src,
        dst: pkt.dst,
        protocol: pkt.protocol,
        length: pkt.length,
        info: pkt.summary,
        malformed: pkt.malformed,
        synthetic: true,
        runner: 'none',
        ethernet: eth ? { srcMac: eth.srcMac, dstMac: eth.dstMac, typeName: eth.typeName } : null,
        ip: ip ? { srcIp: ip.srcIp, dstIp: ip.dstIp, protocolName: ip.protoName, ttl: ip.ttl, fragmented: ip.fragmented } : null,
        tcp: isTcp && transport ? { srcPort: transport.srcPort, dstPort: transport.dstPort, flags: transport.flags, seqNumber: transport.seqNum, ackNumber: transport.ackNum } : null,
        udp: isUdp && transport ? { srcPort: transport.srcPort, dstPort: transport.dstPort, length: transport.length } : null,
        dns: pkt.protocol === 'DNS' ? pkt.layers.app : null,
        tls: pkt.protocol === 'TLS' ? pkt.layers.app : null,
        hexDump
      };
    });

    return NextResponse.json({
      success: true,
      packets,
      totalCount: dissected.length,
      filteredCount: packets.length,
      synthetic: true,
      runner: 'none',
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
    // Random name in the private pcap dir via the engine (wx/0600);
    // the .pcap container cannot carry synthetic marking, so the
    // response marking below is the honest label.
    const exported = await exportToPcap(packets, null, { returnDetails: true });

    return NextResponse.json({
      success: true,
      synthetic: true,
      runner: 'none',
      pcapPath: exported.filePath,
      bytesWritten: exported.bytesWritten,
      packetCount: exported.packetCount
    });
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}
