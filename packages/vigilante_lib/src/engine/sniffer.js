/**
 * VIGILANTE Terminal Packet Sniffer & Protocol Dissector Engine
 * Pure Node.js zero-dependency network packet dissection,
 * Ethernet/IPv4/TCP/UDP/DNS/TLS layer decoding, BPF-style filtering,
 * hex dump formatting, and PCAP file exporter.
 *
 * Honesty notes (sweep4 B-31..B-34, B-60):
 * - generateSyntheticPacketStream() fabricates packets; every buffer it
 *   returns (and the array itself) is marked synthetic:true/runner:'none',
 *   and dissectFullPacket() propagates that marking. There is no live
 *   capture anywhere in this module.
 * - dissectFullPacket() stamps dissection time, not capture time:
 *   `timestamp`/`dissectionTimestamp` are when dissection ran and
 *   `timestampSource` says so; `captureTimestamp` is null unless the
 *   caller supplies one.
 * - Header length fields are validated. Crafted packets are reported
 *   with malformed:true (+ malformedReason) instead of being silently
 *   misdissected as another protocol, and payloads are bounded by the
 *   declared IP totalLength / UDP length so Ethernet padding or
 *   trailers are never parsed as payload.
 */

import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import { getVigilantePcapDir, resolvePathInside } from './config.js';

export const ETHER_TYPES = {
  IPV4: 0x0800,
  ARP: 0x0806,
  IPV6: 0x86dd,
  VLAN: 0x8100,
  QINQ: 0x88a8
};

export const IP_PROTOCOLS = {
  ICMP: 1,
  TCP: 6,
  UDP: 17
};

/** Hard cap on generated synthetic packets (route clamps to 500 too). */
export const MAX_SYNTHETIC_PACKETS = 500;
/** Caps for exportToPcap so a caller cannot force an unbounded write. */
export const MAX_PCAP_EXPORT_PACKETS = 10000;
export const MAX_PCAP_EXPORT_BYTES = 64 * 1024 * 1024;

/**
 * Strip C0/C1 control characters (incl. ESC, so ANSI/OSC terminal
 * escapes cannot ride packet-derived strings into a terminal) and DEL.
 * Tab/newline become a single space; everything else is removed.
 */
export function stripControlChars(value) {
  return String(value ?? '')
    .replace(/[\t\r\n]+/g, ' ')
    .replace(/[\u0000-\u001f\u007f-\u009f]/g, '');
}

function asBuffer(buf) {
  if (Buffer.isBuffer(buf)) return buf;
  if (buf instanceof Uint8Array) return Buffer.from(buf.buffer, buf.byteOffset, buf.byteLength);
  return null;
}

/**
 * Format MAC address from 6-byte buffer
 */
function formatMac(buf, offset = 0) {
  const parts = [];
  for (let i = 0; i < 6; i++) {
    parts.push(buf[offset + i].toString(16).padStart(2, '0'));
  }
  return parts.join(':');
}

/**
 * Dissect Ethernet II Frame (single/double 802.1Q VLAN tags unwrapped).
 * @param {Buffer} buf
 * @returns {Object|null}
 */
export function dissectEthernetFrame(buf) {
  const b = asBuffer(buf);
  if (!b || b.length < 14) return null;

  const dstMac = formatMac(b, 0);
  const srcMac = formatMac(b, 6);
  let etherType = b.readUInt16BE(12);
  let offset = 14;
  const vlans = [];
  while ((etherType === ETHER_TYPES.VLAN || etherType === ETHER_TYPES.QINQ) && vlans.length < 2) {
    if (b.length < offset + 4) {
      return {
        srcMac, dstMac, etherType, typeName: 'VLAN', vlans,
        payload: Buffer.alloc(0), malformed: true,
        malformedReason: 'truncated VLAN tag'
      };
    }
    vlans.push(b.readUInt16BE(offset) & 0x0fff);
    etherType = b.readUInt16BE(offset + 2);
    offset += 4;
  }
  const payload = b.subarray(offset);

  let typeName = 'UNKNOWN';
  if (etherType === ETHER_TYPES.IPV4) typeName = 'IPv4';
  else if (etherType === ETHER_TYPES.IPV6) typeName = 'IPv6';
  else if (etherType === ETHER_TYPES.ARP) typeName = 'ARP';

  return {
    srcMac,
    dstMac,
    etherType,
    typeName,
    vlans,
    payload
  };
}

/**
 * Dissect IPv4 Packet. IHL and totalLength are validated; a bad header
 * yields malformed:true with an empty payload rather than a payload
 * that starts inside (or before) the header. Fragmentation state is
 * surfaced (fragmented/moreFragments/fragmentOffset).
 * @param {Buffer} buf
 * @returns {Object|null}
 */
export function dissectIpPacket(buf) {
  const b = asBuffer(buf);
  if (!b || b.length < 20) return null;

  const version = b[0] >> 4;
  if (version !== 4) return null;

  const ihl = (b[0] & 0x0f) * 4;
  const totalLength = b.readUInt16BE(2);
  const flagsFrag = b.readUInt16BE(6);
  const moreFragments = (flagsFrag & 0x2000) !== 0;
  const fragmentOffset = (flagsFrag & 0x1fff) * 8;
  const fragmented = moreFragments || fragmentOffset > 0;
  const ttl = b[8];
  const protocol = b[9];
  const srcIp = `${b[12]}.${b[13]}.${b[14]}.${b[15]}`;
  const dstIp = `${b[16]}.${b[17]}.${b[18]}.${b[19]}`;

  let protoName = 'UNKNOWN';
  if (protocol === IP_PROTOCOLS.TCP) protoName = 'TCP';
  else if (protocol === IP_PROTOCOLS.UDP) protoName = 'UDP';
  else if (protocol === IP_PROTOCOLS.ICMP) protoName = 'ICMP';

  const base = {
    version: 4, ihl, totalLength, ttl, protocol, protoName, srcIp, dstIp,
    fragmented, moreFragments, fragmentOffset
  };

  if (ihl < 20) {
    return { ...base, payload: Buffer.alloc(0), malformed: true, malformedReason: `invalid IHL ${ihl} (< 20)` };
  }
  if (ihl > b.length) {
    return { ...base, payload: Buffer.alloc(0), malformed: true, malformedReason: `IHL ${ihl} exceeds buffer length ${b.length}` };
  }
  if (totalLength < ihl) {
    return { ...base, payload: Buffer.alloc(0), malformed: true, malformedReason: `totalLength ${totalLength} smaller than IHL ${ihl}` };
  }
  const truncated = totalLength > b.length;
  // Bound by totalLength: Ethernet minimum-frame padding / trailers
  // beyond the IP packet are not payload.
  const payload = b.subarray(ihl, Math.min(totalLength, b.length));
  if (truncated) {
    return { ...base, payload, malformed: true, truncated: true, malformedReason: `totalLength ${totalLength} exceeds captured ${b.length} bytes` };
  }
  return { ...base, payload };
}

/**
 * Dissect TCP Segment. Data offset is validated the same way as IHL.
 * @param {Buffer} buf
 * @returns {Object|null}
 */
export function dissectTcpSegment(buf) {
  const b = asBuffer(buf);
  if (!b || b.length < 20) return null;

  const srcPort = b.readUInt16BE(0);
  const dstPort = b.readUInt16BE(2);
  const seqNum = b.readUInt32BE(4);
  const ackNum = b.readUInt32BE(8);
  const dataOffset = (b[12] >> 4) * 4;
  const flagsByte = b[13];

  const flags = {
    FIN: (flagsByte & 0x01) !== 0,
    SYN: (flagsByte & 0x02) !== 0,
    RST: (flagsByte & 0x04) !== 0,
    PSH: (flagsByte & 0x08) !== 0,
    ACK: (flagsByte & 0x10) !== 0,
    URG: (flagsByte & 0x20) !== 0
  };

  const activeFlags = Object.keys(flags).filter(k => flags[k]).join(',');
  const windowSize = b.readUInt16BE(14);
  const base = { srcPort, dstPort, seqNum, ackNum, dataOffset, flags, activeFlags, windowSize };

  if (dataOffset < 20) {
    return { ...base, payload: Buffer.alloc(0), malformed: true, malformedReason: `invalid TCP data offset ${dataOffset} (< 20)` };
  }
  if (dataOffset > b.length) {
    return { ...base, payload: Buffer.alloc(0), malformed: true, malformedReason: `TCP data offset ${dataOffset} exceeds buffer length ${b.length}` };
  }
  return { ...base, payload: b.subarray(dataOffset) };
}

/**
 * Dissect UDP Datagram. The declared length bounds the payload and is
 * validated (< 8 or beyond the buffer is malformed/truncated).
 * @param {Buffer} buf
 * @returns {Object|null}
 */
export function dissectUdpDatagram(buf) {
  const b = asBuffer(buf);
  if (!b || b.length < 8) return null;

  const srcPort = b.readUInt16BE(0);
  const dstPort = b.readUInt16BE(2);
  const length = b.readUInt16BE(4);
  const checksum = b.readUInt16BE(6);
  const base = { srcPort, dstPort, length, checksum };

  if (length < 8) {
    return { ...base, payload: Buffer.alloc(0), malformed: true, malformedReason: `invalid UDP length ${length} (< 8)` };
  }
  if (length > b.length) {
    return {
      ...base, payload: b.subarray(8), malformed: true, truncated: true,
      malformedReason: `UDP length ${length} exceeds captured ${b.length} bytes`
    };
  }
  return { ...base, payload: b.subarray(8, length) };
}

const DNS_QTYPES = { 1: 'A', 2: 'NS', 5: 'CNAME', 15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV', 65: 'HTTPS' };

/**
 * Parse a DNS name at `offset`, following compression pointers with
 * loop/bounds checks. Returns { name, nextOffset } where nextOffset is
 * the offset just past the name in the original stream (past the first
 * pointer if one was used), or null when the name is truncated/invalid.
 */
function parseDnsName(buf, offset) {
  const labels = [];
  let pos = offset;
  let nextOffset = null;
  let jumps = 0;
  let totalLen = 0;
  for (;;) {
    if (pos >= buf.length) return null;
    const len = buf[pos];
    if (len === 0) {
      if (nextOffset === null) nextOffset = pos + 1;
      break;
    }
    if ((len & 0xc0) === 0xc0) {
      if (pos + 2 > buf.length) return null;
      const target = ((len & 0x3f) << 8) | buf[pos + 1];
      if (nextOffset === null) nextOffset = pos + 2;
      // Pointers must point backwards into the message and cannot loop.
      if (target >= buf.length || ++jumps > 16) return null;
      pos = target;
      continue;
    }
    if ((len & 0xc0) !== 0 || len > 63) return null;
    if (pos + 1 + len > buf.length) return null;
    totalLen += len + 1;
    if (totalLen > 255) return null;
    labels.push(stripControlChars(buf.subarray(pos + 1, pos + 1 + len).toString('ascii')));
    pos += 1 + len;
  }
  return { name: labels.join('.'), nextOffset };
}

/**
 * Dissect DNS Payload. Compression pointers are followed; a truncated
 * or invalid question yields queryName/queryType null with
 * malformed/truncated flags instead of a fabricated 'unknown.domain'/'A'.
 * @param {Buffer} buf
 * @returns {Object|null}
 */
export function dissectDnsPayload(buf) {
  const b = asBuffer(buf);
  if (!b || b.length < 12) return null;

  const id = b.readUInt16BE(0);
  const flags = b.readUInt16BE(2);
  const isResponse = (flags >> 15) === 1;
  const qdCount = b.readUInt16BE(4);
  const anCount = b.readUInt16BE(6);
  const base = { id, isResponse, qdCount, anCount };

  if (qdCount === 0) {
    return { ...base, queryName: null, queryType: null, queryClass: null };
  }
  const parsed = parseDnsName(b, 12);
  if (!parsed || parsed.nextOffset + 4 > b.length) {
    return {
      ...base, queryName: null, queryType: null, queryClass: null,
      malformed: true, truncated: true,
      malformedReason: 'truncated or invalid DNS question'
    };
  }
  const qtype = b.readUInt16BE(parsed.nextOffset);
  const qclass = b.readUInt16BE(parsed.nextOffset + 2);
  return {
    ...base,
    queryName: parsed.name || null,
    queryType: DNS_QTYPES[qtype] || `TYPE${qtype}`,
    queryClass: qclass
  };
}

/**
 * Dissect a TLS record / ClientHello by walking the structure
 * (record -> handshake -> session id -> cipher suites -> compression
 * -> extensions -> SNI / supported_versions). No whole-payload scan:
 * SNI is only reported when the extension structure actually parses,
 * otherwise sni is null (with malformed/truncated when bounds fail).
 * @param {Buffer} buf
 * @returns {Object|null}
 */
export function dissectTlsPayload(buf) {
  const b = asBuffer(buf);
  if (!b || b.length < 5) return null;

  const contentType = b[0];
  if (contentType !== 22) return null; // 22 = Handshake

  const version = b.readUInt16BE(1);
  const recordLength = b.readUInt16BE(3);
  const recordEnd = Math.min(b.length, 5 + recordLength);
  const truncated = 5 + recordLength > b.length;

  let tlsVersion = version === 0x0301 ? 'TLS 1.0'
    : version === 0x0302 ? 'TLS 1.1'
    : version === 0x0303 ? 'TLS 1.2'
    : 'TLS';

  if (b.length < 9) {
    return {
      contentType: 'Handshake', handshakeType: 'Unknown', tlsVersion, sni: null,
      malformed: true, truncated: true, malformedReason: 'truncated TLS handshake header'
    };
  }
  const handshakeTypeByte = b[5]; // 1 = Client Hello
  const handshakeType = handshakeTypeByte === 1 ? 'Client Hello' : 'Server Hello / Other';
  const base = { contentType: 'Handshake', handshakeType, sni: null };

  if (handshakeTypeByte !== 1) {
    return { ...base, tlsVersion, ...(truncated ? { truncated: true } : {}) };
  }

  // ClientHello body starts after record(5) + handshake header(4).
  let pos = 9;
  const need = (n) => pos + n <= recordEnd;
  const fail = (reason) => ({
    ...base, tlsVersion, malformed: true, truncated: true, malformedReason: reason
  });

  if (!need(2 + 32)) return fail('truncated ClientHello version/random');
  pos += 2 + 32;
  if (!need(1)) return fail('truncated ClientHello session id length');
  const sessionIdLen = b[pos];
  pos += 1;
  if (!need(sessionIdLen)) return fail('truncated ClientHello session id');
  pos += sessionIdLen;
  if (!need(2)) return fail('truncated ClientHello cipher suites length');
  const cipherLen = b.readUInt16BE(pos);
  pos += 2;
  if (cipherLen === 0 || cipherLen % 2 !== 0 || !need(cipherLen)) return fail('invalid ClientHello cipher suites');
  pos += cipherLen;
  if (!need(1)) return fail('truncated ClientHello compression length');
  const compressionLen = b[pos];
  pos += 1;
  if (compressionLen === 0 || !need(compressionLen)) return fail('invalid ClientHello compression methods');
  pos += compressionLen;

  let sni = null;
  if (pos < recordEnd) {
    if (!need(2)) return fail('truncated ClientHello extensions length');
    const extensionsLen = b.readUInt16BE(pos);
    pos += 2;
    const extensionsEnd = pos + extensionsLen;
    if (extensionsEnd > recordEnd) return fail('ClientHello extensions exceed record');
    while (pos + 4 <= extensionsEnd) {
      const extType = b.readUInt16BE(pos);
      const extLen = b.readUInt16BE(pos + 2);
      const extStart = pos + 4;
      const extEnd = extStart + extLen;
      if (extEnd > extensionsEnd) return fail('TLS extension exceeds extensions block');
      if (extType === 0x0000 && extLen >= 5) {
        // server_name: listLen(2) nameType(1) nameLen(2) name
        const listLen = b.readUInt16BE(extStart);
        if (listLen + 2 === extLen && b[extStart + 2] === 0x00) {
          const nameLen = b.readUInt16BE(extStart + 3);
          if (nameLen + 3 === listLen && extStart + 5 + nameLen <= extEnd) {
            const candidate = stripControlChars(
              b.subarray(extStart + 5, extStart + 5 + nameLen).toString('utf8')
            ).trim();
            // Only a plausible hostname is reported as SNI.
            if (/^(?=.{1,253}$)[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)*$/.test(candidate)) {
              sni = candidate;
            }
          }
        }
      } else if (extType === 0x002b && extLen >= 3) {
        // supported_versions (ClientHello form): listLen(1) then u16s.
        const listLen = b[extStart];
        for (let i = 0; i + 1 < Math.min(listLen, extLen - 1); i += 2) {
          if (b.readUInt16BE(extStart + 1 + i) === 0x0304) tlsVersion = 'TLS 1.3';
        }
      }
      pos = extEnd;
    }
    if (pos !== extensionsEnd) return fail('trailing bytes in ClientHello extensions');
  }

  return { ...base, tlsVersion, sni, ...(truncated ? { truncated: true } : {}) };
}

/**
 * Dissect a complete raw network packet through all protocol layers.
 * Fragmented or malformed IP/transport headers stop descent: the
 * packet is labelled, never misdissected as TCP/UDP/DNS/TLS.
 * @param {Buffer} rawBuf
 * @param {number} [packetIndex=1]
 * @param {Object} [options]
 * @param {boolean} [options.synthetic] Mark the result synthetic
 *   (also inherited from a buffer produced by generateSyntheticPacketStream).
 * @param {number|null} [options.captureTimestamp] Real capture time, if known.
 * @returns {Object} Fully decoded packet
 */
export function dissectFullPacket(rawBuf, packetIndex = 1, options = {}) {
  const buf = asBuffer(rawBuf) || Buffer.alloc(0);
  const dissectionTimestamp = Date.now();
  const synthetic = options.synthetic === true || rawBuf?.synthetic === true;
  const captureTimestamp = Number.isFinite(options.captureTimestamp)
    ? options.captureTimestamp
    : null;

  const eth = dissectEthernetFrame(buf);
  let ip = null;
  let transport = null;
  let app = null;
  let protocol = 'ETHERNET';
  let src = eth?.srcMac || 'unknown';
  let dst = eth?.dstMac || 'unknown';
  let summary = `Frame length ${buf.length} bytes`;
  let malformed = false;
  let malformedReason = null;

  if (!eth) {
    malformed = true;
    malformedReason = 'frame shorter than Ethernet header';
    protocol = 'UNKNOWN';
    summary = `Malformed frame (${buf.length} bytes): ${malformedReason}`;
  } else if (eth.malformed) {
    malformed = true;
    malformedReason = eth.malformedReason;
    summary = `Malformed Ethernet frame: ${malformedReason}`;
  } else if (eth.etherType === ETHER_TYPES.IPV4 && eth.payload) {
    ip = dissectIpPacket(eth.payload);
    if (!ip) {
      malformed = true;
      malformedReason = 'IPv4 ethertype but payload is not a valid IPv4 header';
      protocol = 'IPv4';
      summary = `Malformed IPv4 packet: ${malformedReason}`;
    } else {
      src = ip.srcIp;
      dst = ip.dstIp;
      protocol = ip.protoName;
      if (ip.malformed) {
        malformed = true;
        malformedReason = ip.malformedReason;
        summary = `Malformed IPv4 packet: ${malformedReason}`;
      } else if (ip.fragmented) {
        // A fragment (especially a non-first one) does not contain a
        // complete transport header; do not dissect it as TCP/UDP.
        protocol = 'IPv4';
        summary = `IPv4 fragment (offset=${ip.fragmentOffset}, MF=${ip.moreFragments}) proto=${ip.protoName} — transport not dissected`;
      } else if (ip.protocol === IP_PROTOCOLS.TCP && ip.payload) {
        transport = dissectTcpSegment(ip.payload);
        if (!transport) {
          malformed = true;
          malformedReason = 'TCP payload shorter than TCP header';
          summary = `Malformed TCP segment: ${malformedReason}`;
        } else {
          src = `${ip.srcIp}:${transport.srcPort}`;
          dst = `${ip.dstIp}:${transport.dstPort}`;
          if (transport.malformed) {
            malformed = true;
            malformedReason = transport.malformedReason;
            summary = `Malformed TCP segment: ${malformedReason}`;
          } else {
            summary = `TCP ${transport.activeFlags || 'NO_FLAGS'} Seq=${transport.seqNum} Ack=${transport.ackNum} Win=${transport.windowSize}`;
            if (transport.payload.length > 5 && transport.payload[0] === 22) {
              app = dissectTlsPayload(transport.payload);
              if (app && !app.malformed) {
                protocol = 'TLS';
                summary = `${app.handshakeType}${app.sni ? ` SNI=${app.sni}` : ''} (${app.tlsVersion})`;
              } else if (app?.malformed) {
                summary = `TLS handshake (malformed: ${app.malformedReason})`;
              }
            } else if (transport.payload.length > 4) {
              const firstLine = stripControlChars(
                transport.payload.subarray(0, 64).toString('ascii').split('\r\n')[0]
              );
              if (/^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|HTTP\/)/.test(firstLine)) {
                protocol = 'HTTP';
                summary = firstLine.substring(0, 48);
              }
            }
          }
        }
      } else if (ip.protocol === IP_PROTOCOLS.UDP && ip.payload) {
        transport = dissectUdpDatagram(ip.payload);
        if (!transport) {
          malformed = true;
          malformedReason = 'UDP payload shorter than UDP header';
          summary = `Malformed UDP datagram: ${malformedReason}`;
        } else {
          src = `${ip.srcIp}:${transport.srcPort}`;
          dst = `${ip.dstIp}:${transport.dstPort}`;
          if (transport.malformed) {
            malformed = true;
            malformedReason = transport.malformedReason;
            summary = `Malformed UDP datagram: ${malformedReason}`;
          } else {
            summary = `UDP Len=${transport.length}`;
            if (transport.srcPort === 53 || transport.dstPort === 53) {
              app = dissectDnsPayload(transport.payload);
              if (app) {
                protocol = 'DNS';
                summary = app.malformed
                  ? `DNS (malformed: ${app.malformedReason})`
                  : `Standard query${app.isResponse ? ' response' : ''} ${app.queryType || ''} ${app.queryName || ''}`.trim();
              }
            }
          }
        }
      }
    }
  } else if (eth.etherType === ETHER_TYPES.IPV6) {
    protocol = 'IPv6';
    summary = 'IPv6 frame (not dissected)';
  } else if (eth.etherType === ETHER_TYPES.ARP) {
    protocol = 'ARP';
    summary = 'ARP frame (not dissected)';
  }

  return {
    index: packetIndex,
    // `timestamp` is dissection time, kept for back-compat; it is NOT
    // a capture time. captureTimestamp is null unless caller-supplied.
    timestamp: captureTimestamp ?? dissectionTimestamp,
    dissectionTimestamp,
    captureTimestamp,
    timestampSource: captureTimestamp !== null ? 'capture' : 'dissection',
    length: buf.length,
    protocol,
    src: stripControlChars(src),
    dst: stripControlChars(dst),
    summary: stripControlChars(summary),
    malformed,
    ...(malformedReason ? { malformedReason } : {}),
    ...(synthetic ? { synthetic: true, runner: 'none' } : {}),
    layers: {
      ethernet: eth,
      ip,
      transport,
      app
    },
    rawBuffer: buf
  };
}

function hostPart(endpoint) {
  const s = String(endpoint ?? '');
  if (s.startsWith('[')) {
    const close = s.indexOf(']');
    return close > 0 ? s.slice(1, close) : s;
  }
  const idx = s.lastIndexOf(':');
  // Only strip a trailing :port when what follows is all digits and
  // the host part is not itself an IPv6 literal (multiple colons).
  if (idx > 0 && /^\d+$/.test(s.slice(idx + 1)) && s.indexOf(':') === idx) {
    return s.slice(0, idx);
  }
  return s;
}

function portPart(endpoint) {
  const s = String(endpoint ?? '');
  const idx = s.lastIndexOf(':');
  if (idx < 0) return null;
  const tail = s.slice(idx + 1);
  return /^\d+$/.test(tail) ? Number(tail) : null;
}

/**
 * Filter packet against a simple expression ('tcp', 'dns', 'port 443',
 * 'host 10.0.0.1', 'ip.src == 10.0.0.1'). Null-safe for both the engine
 * shape ({layers, summary, src, dst}) and mapped shapes ({ip, tcp, udp,
 * info, src, dst}) — a missing layers/summary never throws. Port and
 * host matching is exact ('port 44' does not match :443,
 * 'host 10.0.0.1' does not match 10.0.0.10).
 * @param {Object} packet
 * @param {string} filterExpr
 * @returns {boolean}
 */
export function filterPacket(packet, filterExpr = '') {
  const f = String(filterExpr ?? '').trim().toLowerCase();
  if (!f) return true;
  if (!packet || typeof packet !== 'object') return false;

  const protocol = String(packet.protocol ?? '').toLowerCase();
  const ipProto = String(
    packet.layers?.ip?.protoName ?? packet.ip?.protoName ?? packet.ip?.protocolName ?? ''
  ).toLowerCase();
  const transport = packet.layers?.transport ?? packet.tcp ?? packet.udp ?? null;
  const src = String(packet.src ?? '');
  const dst = String(packet.dst ?? '');
  const summary = String(packet.summary ?? packet.info ?? '');

  if (['tcp', 'udp', 'dns', 'tls', 'http'].includes(f)) {
    return protocol === f || ipProto === f;
  }

  const portMatch = f.match(/^port\s+(\d{1,5})$/);
  if (portMatch) {
    const port = Number(portMatch[1]);
    if (port > 65535) return false;
    const ports = [
      transport?.srcPort, transport?.dstPort,
      packet.tcp?.srcPort, packet.tcp?.dstPort,
      packet.udp?.srcPort, packet.udp?.dstPort,
      portPart(src), portPart(dst)
    ].filter(p => p != null).map(Number);
    return ports.includes(port);
  }

  const hostMatch = f.match(/^(?:host|ip\.addr\s*==)\s+(\S+)$/);
  if (hostMatch) {
    const host = hostMatch[1];
    const hosts = [
      hostPart(src), hostPart(dst),
      packet.layers?.ip?.srcIp, packet.layers?.ip?.dstIp,
      packet.ip?.srcIp, packet.ip?.dstIp
    ].filter(Boolean).map(h => String(h).toLowerCase());
    return hosts.includes(host);
  }
  const srcMatch = f.match(/^ip\.src\s*==\s*(\S+)$/);
  if (srcMatch) {
    const hosts = [hostPart(src), packet.layers?.ip?.srcIp, packet.ip?.srcIp]
      .filter(Boolean).map(h => String(h).toLowerCase());
    return hosts.includes(srcMatch[1]);
  }
  const dstMatch = f.match(/^ip\.dst\s*==\s*(\S+)$/);
  if (dstMatch) {
    const hosts = [hostPart(dst), packet.layers?.ip?.dstIp, packet.ip?.dstIp]
      .filter(Boolean).map(h => String(h).toLowerCase());
    return hosts.includes(dstMatch[1]);
  }

  return summary.toLowerCase().includes(f) ||
         src.toLowerCase().includes(f) ||
         dst.toLowerCase().includes(f);
}

/**
 * Format binary buffer into classic Wireshark-style Hex + ASCII representation
 * @param {Buffer} buf
 * @param {number} [maxBytes=128]
 * @returns {string} Formatted hex string
 */
export function formatHexDump(buf, maxBytes = 128) {
  const b = asBuffer(buf);
  if (!b) return '';
  const cap = Number.isFinite(maxBytes) && maxBytes > 0 ? Math.floor(maxBytes) : 128;
  const slice = b.subarray(0, cap);
  const lines = [];

  for (let i = 0; i < slice.length; i += 16) {
    const chunk = slice.subarray(i, i + 16);
    const hex = [];
    const ascii = [];

    for (let j = 0; j < 16; j++) {
      if (j < chunk.length) {
        const byte = chunk[j];
        hex.push(byte.toString(16).padStart(2, '0'));
        ascii.push(byte >= 32 && byte <= 126 ? String.fromCharCode(byte) : '.');
      } else {
        hex.push('  ');
        ascii.push(' ');
      }
    }

    const offsetStr = i.toString(16).padStart(4, '0');
    const hexStr1 = hex.slice(0, 8).join(' ');
    const hexStr2 = hex.slice(8, 16).join(' ');
    lines.push(`${offsetStr}   ${hexStr1}  ${hexStr2}   |${ascii.join('')}|`);
  }

  if (b.length > cap) {
    lines.push(`... [${b.length - cap} additional bytes omitted]`);
  }

  return lines.join('\n');
}

/**
 * Export packets to standard Global PCAP format.
 *
 * Safety: the destination is created with O_EXCL ('wx') and mode 0600,
 * so a pre-planted symlink or an existing file is never followed or
 * truncated — the write fails instead. Packets lacking raw bytes or a
 * valid timestamp are rejected (no fabricated zero packet). Packet
 * count and total size are capped and the file is streamed, not
 * concatenated in memory. When `filePath` is omitted a random name in
 * the private pcap dir is used; pass options.returnDetails to learn it.
 * When options.baseDir is given the destination must resolve inside it
 * (lexically and, for the parent directory, after realpath).
 *
 * Back-compat: returns the byte count as a number unless
 * options.returnDetails is true, in which case it returns
 * { bytesWritten, filePath, packetCount, synthetic, runner } where
 * synthetic/runner reflect whether any exported packet was synthetic
 * (the pcap container itself carries no such marking).
 *
 * @param {Array<Object>} packets Decoded packet objects
 * @param {string} [filePath]
 * @param {Object} [options]
 * @returns {Promise<number|Object>} Bytes written (or details object)
 */
export async function exportToPcap(packets = [], filePath, options = {}) {
  if (!Array.isArray(packets)) throw new TypeError('exportToPcap: packets must be an array');
  if (packets.length > MAX_PCAP_EXPORT_PACKETS) {
    throw new Error(`exportToPcap: refusing to export ${packets.length} packets (cap ${MAX_PCAP_EXPORT_PACKETS})`);
  }

  // Validate everything before creating the file.
  let totalBytes = 24;
  const prepared = packets.map((pkt, i) => {
    const raw = asBuffer(pkt?.rawBuffer ?? pkt?.raw);
    if (!raw || raw.length === 0) {
      throw new Error(`exportToPcap: packet ${i + 1} has no raw bytes; refusing to fabricate one`);
    }
    const ts = pkt?.captureTimestamp ?? pkt?.timestamp ?? pkt?.dissectionTimestamp;
    if (!Number.isFinite(ts) || ts < 0) {
      throw new Error(`exportToPcap: packet ${i + 1} has no valid timestamp; refusing to fabricate one`);
    }
    const sec = Math.floor(ts / 1000);
    if (sec > 0xffffffff) {
      throw new Error(`exportToPcap: packet ${i + 1} timestamp out of pcap range`);
    }
    totalBytes += 16 + raw.length;
    return { raw, sec, usec: Math.floor((ts % 1000) * 1000), synthetic: pkt?.synthetic === true };
  });
  if (totalBytes > MAX_PCAP_EXPORT_BYTES) {
    throw new Error(`exportToPcap: refusing to export ${totalBytes} bytes (cap ${MAX_PCAP_EXPORT_BYTES})`);
  }
  const anySynthetic = prepared.some(p => p.synthetic);

  let destPath = filePath;
  if (!destPath) {
    const pcapDir = getVigilantePcapDir();
    await fs.mkdir(pcapDir, { recursive: true, mode: 0o700 });
    await fs.chmod(pcapDir, 0o700).catch(() => {});
    destPath = path.join(
      pcapDir,
      `vigilante-capture-${Date.now()}-${crypto.randomBytes(8).toString('hex')}.pcap`
    );
  } else if (options.baseDir) {
    destPath = resolvePathInside(options.baseDir, path.relative(path.resolve(options.baseDir), path.resolve(destPath)));
    const parentReal = await fs.realpath(path.dirname(destPath)).catch(() => null);
    const baseReal = await fs.realpath(options.baseDir).catch(() => null);
    if (!parentReal || !baseReal || (parentReal !== baseReal && !parentReal.startsWith(baseReal + path.sep))) {
      throw new Error(`exportToPcap: destination parent escapes base directory '${options.baseDir}'`);
    }
    destPath = path.join(parentReal, path.basename(destPath));
  }

  const globalHeader = Buffer.alloc(24);
  globalHeader.writeUInt32BE(0xa1b2c3d4, 0); // Magic number
  globalHeader.writeUInt16BE(2, 4);          // Version major (2)
  globalHeader.writeUInt16BE(4, 6);          // Version minor (4)
  globalHeader.writeInt32BE(0, 8);           // Timezone offset
  globalHeader.writeUInt32BE(0, 12);         // Timestamp accuracy
  globalHeader.writeUInt32BE(65535, 16);     // Snaplen
  globalHeader.writeUInt32BE(1, 20);         // Linktype: 1 = Ethernet

  // 'wx' = O_CREAT|O_EXCL: fails on an existing file or any symlink
  // (including dangling) instead of following/truncating it.
  const handle = await fs.open(destPath, 'wx', 0o600);
  let written = 0;
  try {
    await handle.write(globalHeader);
    written += globalHeader.length;
    for (const pkt of prepared) {
      const pcapPktHeader = Buffer.alloc(16);
      pcapPktHeader.writeUInt32BE(pkt.sec, 0);
      pcapPktHeader.writeUInt32BE(pkt.usec, 4);
      pcapPktHeader.writeUInt32BE(pkt.raw.length, 8);  // Captured length
      pcapPktHeader.writeUInt32BE(pkt.raw.length, 12); // Original length
      await handle.write(pcapPktHeader);
      await handle.write(pkt.raw);
      written += 16 + pkt.raw.length;
    }
    await handle.sync().catch(() => {});
  } catch (err) {
    await handle.close().catch(() => {});
    // We created this file exclusively; remove the partial export.
    await fs.unlink(destPath).catch(() => {});
    throw err;
  }
  await handle.close();

  if (options.returnDetails) {
    return {
      bytesWritten: written,
      filePath: destPath,
      packetCount: prepared.length,
      synthetic: anySynthetic,
      runner: anySynthetic ? 'none' : null
    };
  }
  return written;
}

function syntheticTemplates() {
  // Packet 1: DNS Query for api.c2-exfil.com
  const dnsBuf = Buffer.concat([
    Buffer.from([0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00]),
    // IPv4 Header (20 bytes: src 10.0.0.5, dst 8.8.8.8, proto 17 UDP, totalLength 62)
    Buffer.from([
      0x45, 0x00, 0x00, 0x3e, 0x12, 0x34, 0x00, 0x00, 0x40, 0x11, 0x00, 0x00,
      10, 0, 0, 5, 8, 8, 8, 8
    ]),
    // UDP Header (8 bytes: src port 54321, dst port 53, len 42)
    Buffer.from([0xd4, 0x31, 0x00, 0x35, 0x00, 0x2a, 0x00, 0x00]),
    // DNS Payload (Transaction ID 0x1337, Query: api.c2-exfil.com)
    Buffer.from([
      0x13, 0x37, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
      0x03, 0x61, 0x70, 0x69, 0x08, 0x63, 0x32, 0x2d, 0x65, 0x78, 0x66, 0x69, 0x6c, 0x03, 0x63, 0x6f, 0x6d, 0x00,
      0x00, 0x01, 0x00, 0x01
    ])
  ]);

  // Packet 2: TCP SYN to Port 443
  const tcpSynBuf = Buffer.concat([
    Buffer.from([0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00]),
    Buffer.from([
      0x45, 0x00, 0x00, 0x28, 0x22, 0x22, 0x00, 0x00, 0x40, 0x06, 0x00, 0x00,
      10, 0, 0, 5, 198, 51, 100, 42
    ]),
    // TCP Header (20 bytes: src 45678, dst 443, flags SYN 0x02)
    Buffer.from([
      0xb2, 0x6e, 0x01, 0xbb, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
      0x50, 0x02, 0x72, 0x10, 0x00, 0x00, 0x00, 0x00
    ])
  ]);

  // Packet 3: TLS Client Hello with SNI: evil-c2.net.
  // Lengths are internally consistent (IP totalLength, TLS record and
  // handshake lengths, extensions block length) so the structured
  // dissector parses it without trusting a payload scan.
  const tlsExtensions = Buffer.from([
    // Extension: Server Name Indication (0x0000), len 16
    0x00, 0x00, 0x00, 0x10,
    0x00, 0x0e, 0x00, 0x00, 0x0b,
    0x65, 0x76, 0x69, 0x6c, 0x2d, 0x63, 0x32, 0x2e, 0x6e, 0x65, 0x74
  ]);
  const clientHelloBody = Buffer.concat([
    Buffer.from([0x03, 0x03]),       // client version
    Buffer.alloc(32, 0xaa),          // Random
    Buffer.from([0x00]),             // Session ID len
    Buffer.from([0x00, 0x02, 0x13, 0x01]), // Cipher Suites
    Buffer.from([0x01, 0x00]),       // Compression
    Buffer.from([0x00, tlsExtensions.length]),
    tlsExtensions
  ]);
  const handshake = Buffer.concat([
    Buffer.from([0x01, 0x00, (clientHelloBody.length >> 8) & 0xff, clientHelloBody.length & 0xff]),
    clientHelloBody
  ]);
  const tlsRecord = Buffer.concat([
    Buffer.from([0x16, 0x03, 0x03, (handshake.length >> 8) & 0xff, handshake.length & 0xff]),
    handshake
  ]);
  const tlsIpTotal = 20 + 20 + tlsRecord.length;
  const tlsBuf = Buffer.concat([
    Buffer.from([0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00]),
    Buffer.from([
      0x45, 0x00, (tlsIpTotal >> 8) & 0xff, tlsIpTotal & 0xff, 0x33, 0x33, 0x00, 0x00, 0x40, 0x06, 0x00, 0x00,
      10, 0, 0, 5, 198, 51, 100, 42
    ]),
    Buffer.from([
      0xb2, 0x6e, 0x01, 0xbb, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x02,
      0x50, 0x18, 0x72, 0x10, 0x00, 0x00, 0x00, 0x00
    ]),
    tlsRecord
  ]);

  return [dnsBuf, tcpSynBuf, tlsBuf];
}

/**
 * Generate synthetic network packets for testing & unprivileged
 * environments. These are fabricated — the returned array and every
 * buffer in it carry synthetic:true / runner:'none' (Rule 4).
 *
 * Exactly `count` packets are generated (templates cycle with varied
 * IP id / ports / sequence / DNS transaction id), clamped to
 * MAX_SYNTHETIC_PACKETS; when the request exceeds the cap the array's
 * `truncated`/`requestedCount` properties say so instead of silently
 * returning fewer.
 * @param {number} [count=5]
 * @returns {Array<Buffer>} array with synthetic/runner/requestedCount/
 *   generatedCount/truncated properties
 */
export function generateSyntheticPacketStream(count = 5) {
  const requested = Number.isFinite(count) ? Math.max(0, Math.floor(count)) : 5;
  const generated = Math.min(requested, MAX_SYNTHETIC_PACKETS);
  const templates = syntheticTemplates();
  const packets = [];

  for (let i = 0; i < generated; i++) {
    const buf = Buffer.from(templates[i % templates.length]);
    if (i >= templates.length) {
      const cycle = Math.floor(i / templates.length);
      // Vary fields so repeated templates are distinct packets:
      // IP identification (eth 14 + ip offset 4), source port
      // (eth+ip+transport offset 0), and per-protocol ids.
      buf.writeUInt16BE((0x1000 + i) & 0xffff, 14 + 4);
      const transportOffset = 14 + 20;
      const srcPort = buf.readUInt16BE(transportOffset);
      buf.writeUInt16BE((srcPort + cycle) & 0xffff || 1024, transportOffset);
      if (i % templates.length === 0) {
        // DNS transaction id (eth+ip+udp = 42)
        buf.writeUInt16BE((0x1337 + cycle) & 0xffff, 42);
      } else {
        // TCP sequence number
        buf.writeUInt32BE((buf.readUInt32BE(transportOffset + 4) + cycle) >>> 0, transportOffset + 4);
      }
    }
    buf.synthetic = true;
    buf.runner = 'none';
    packets.push(buf);
  }

  packets.synthetic = true;
  packets.runner = 'none';
  packets.requestedCount = requested;
  packets.generatedCount = generated;
  packets.truncated = requested > generated;
  return packets;
}
