/**
 * VIGILANTE Interactive Terminal Packet Sniffer & Dissector View
 * React Ink Wireshark-in-Terminal UI:
 * Packet list, hierarchical protocol layer tree,
 * and side-by-side Hex + ASCII packet inspection pane.
 */

import React, { useState, useMemo } from 'react';
import { Box, Text, useInput, useApp } from 'ink';
import { useTheme } from './theme.js';
import {
  dissectFullPacket,
  filterPacket,
  formatHexDump,
  exportToPcap
} from '../engine/sniffer.js';

/**
 * D-4: this view previously generated a synthetic packet stream when
 * no packets were supplied — which is how App wires it — and presented
 * it under a `[LIVE]` header ("Capturing live network packets..."),
 * with `[s]` exporting the invented packets to a real .pcap that could
 * be mistaken for captured evidence. The synthetic generation is
 * deleted: with no `initialPackets` the view shows an honest
 * no-capture-source state. This view has no live capture mechanism,
 * so supplied packets are labelled as a provided capture, never LIVE.
 * Callers passing synthetic/demo packets must say so via
 * `synthetic: true`; synthetic captures are bannered and PCAP export
 * is blocked for them (fail-closed: no synthetic pcap as evidence).
 */
export function SnifferView({ onReturn = null, initialPackets = null, synthetic = false }) {
  const theme = useTheme();
  const { exit } = useApp();

  const hasPackets = Array.isArray(initialPackets) && initialPackets.length > 0;
  // Synthetic buffers self-mark (synthetic:true); derive from them too
  // so a caller that forgets the prop cannot present demo packets as a
  // real capture.
  const isSynthetic = synthetic === true || (hasPackets && initialPackets.some(b => b?.synthetic === true));

  const packets = useMemo(() => {
    if (!hasPackets) return [];
    return initialPackets.map((buf, i) => dissectFullPacket(buf, i + 1));
  }, [hasPackets, initialPackets]);

  const [selectedIndex, setSelectedIndex] = useState(0);
  const [activeFilter, setActiveFilter] = useState('');
  const [statusMessage, setStatusMessage] = useState(
    !hasPackets
      ? 'No capture source connected — no packets. Provide initialPackets from a real capture to dissect them here.'
      : isSynthetic
        ? `Loaded ${initialPackets.length} SYNTHETIC demo packet(s). Not a capture; PCAP export is disabled.`
        : `Loaded ${initialPackets.length} packet(s) from provided capture (not a live capture).`
  );

  // Filtered packets
  const filteredPackets = useMemo(() => {
    if (!activeFilter) return packets;
    return packets.filter(p => filterPacket(p, activeFilter));
  }, [packets, activeFilter]);

  const selectedPacket = filteredPackets[selectedIndex] || filteredPackets[0] || null;

  useInput((input, key) => {
    if (key.escape || input === 'q') {
      if (typeof onReturn === 'function') {
        onReturn();
      } else {
        exit();
      }
      return;
    }

    if (key.upArrow || input === 'k') {
      setSelectedIndex(idx => Math.max(0, idx - 1));
    }
    if (key.downArrow || input === 'j') {
      setSelectedIndex(idx => Math.min(Math.max(0, filteredPackets.length - 1), idx + 1));
    }

    // Cycle filter
    if (input === 'f' || input === 'F') {
      if (!activeFilter) setActiveFilter('dns');
      else if (activeFilter === 'dns') setActiveFilter('tls');
      else if (activeFilter === 'tls') setActiveFilter('tcp');
      else setActiveFilter('');
      setSelectedIndex(0);
    }

    // Save capture to PCAP — real provided captures only. Synthetic
    // packets must never be written out as a .pcap evidence file, and
    // with no packets there is nothing to export.
    if (input === 's' || input === 'S') {
      if (isSynthetic) {
        setStatusMessage('✖ PCAP export blocked: these packets are SYNTHETIC demo data, not a capture.');
        return;
      }
      if (packets.length === 0) {
        setStatusMessage('✖ PCAP export blocked: no capture source connected, nothing to export.');
        return;
      }
      // Random name in the private pcap dir (engine wx/0600), not a
      // predictable tmp path.
      exportToPcap(packets, null, { returnDetails: true }).then(({ bytesWritten, filePath }) => {
        setStatusMessage(`Saved ${packets.length} packets (${bytesWritten} bytes) to ${filePath}`);
      }).catch(err => {
        setStatusMessage(`Error saving PCAP: ${err.message}`);
      });
    }
  });

  const getProtocolColor = (proto) => {
    switch (proto) {
      case 'TCP': return 'cyan';
      case 'UDP': return 'magenta';
      case 'DNS': return 'green';
      case 'TLS': return 'yellow';
      case 'HTTP': return 'blue';
      default: return 'gray';
    }
  };

  const hexDumpText = useMemo(() => {
    if (!selectedPacket || !selectedPacket.rawBuffer) return 'No packet selected';
    return formatHexDump(selectedPacket.rawBuffer, 128);
  }, [selectedPacket]);

  const sourceTag = !hasPackets
    ? '[NO SOURCE]'
    : isSynthetic
      ? '[SYNTHETIC]'
      : '[PROVIDED CAPTURE]';

  return React.createElement(
    Box,
    { flexDirection: 'column', width: '100%' },

    // Header Bar
    React.createElement(
      Box,
      {
        justifyContent: 'space-between',
        borderStyle: 'double',
        borderColor: theme.border || 'cyan',
        paddingX: 1,
        marginBottom: 1
      },
      React.createElement(
        Box,
        null,
        React.createElement(Text, { bold: true, color: 'cyan' }, '🦈 VIGILANTE TERMINAL PACKET SNIFFER '),
        React.createElement(Text, { color: 'gray' }, '| Deep Protocol Dissector')
      ),
      React.createElement(
        Box,
        null,
        React.createElement(
          Text,
          { color: hasPackets && !isSynthetic ? 'green' : 'yellow', bold: true },
          `${sourceTag} `
        ),
        React.createElement(Text, { color: 'yellow', bold: true }, `Packets: ${packets.length} `),
        React.createElement(Text, { color: 'gray' }, `| Filter: ${activeFilter || 'ALL'}`)
      )
    ),

    isSynthetic && hasPackets
      ? React.createElement(
          Box,
          { borderStyle: 'single', borderColor: 'yellow', paddingX: 1, marginBottom: 1 },
          React.createElement(
            Text,
            { color: 'yellow', bold: true },
            '⚠ SYNTHETIC PACKETS: demo data, not captured traffic. PCAP export is disabled.'
          )
        )
      : null,

    // Hotkey Banner — only keys this view handles. (The old [Space]
    // Pause/Resume toggled a flag on a stream that never streamed.)
    React.createElement(
      Box,
      { flexDirection: 'row', paddingX: 1, marginBottom: 1 },
      React.createElement(Text, { color: 'yellow', bold: true }, '[↑/↓ or j/k] '),
      React.createElement(Text, { color: 'white' }, 'Select Packet  '),
      React.createElement(Text, { color: 'cyan', bold: true }, '[f] '),
      React.createElement(Text, { color: 'white' }, `Filter (${activeFilter || 'None'})  `),
      React.createElement(Text, { color: isSynthetic || !hasPackets ? 'gray' : 'green', bold: true }, '[s] '),
      React.createElement(
        Text,
        { color: isSynthetic || !hasPackets ? 'gray' : 'white' },
        isSynthetic ? 'Export PCAP (disabled: synthetic)  ' : 'Export PCAP  '
      ),
      React.createElement(Text, { color: 'gray' }, '[q/Esc] Return to Hub')
    ),

    !hasPackets
      ? React.createElement(
          Box,
          { borderStyle: 'double', borderColor: 'yellow', flexDirection: 'column', padding: 1, marginBottom: 1 },
          React.createElement(
            Text,
            { color: 'yellow', bold: true },
            '⚠ NO CAPTURE SOURCE CONNECTED'
          ),
          React.createElement(
            Text,
            { color: 'white' },
            'This view does not capture live traffic and no packets have been ' +
              'provided to it, so there is nothing to dissect or export.'
          ),
          React.createElement(
            Text,
            { color: 'gray' },
            'Pass `initialPackets` (raw frame buffers) from a real capture to inspect them here.'
          )
        )
      : null,

    // Top Pane: Packet List Table
    React.createElement(
      Box,
      {
        flexDirection: 'column',
        borderStyle: 'single',
        borderColor: 'gray',
        paddingX: 1,
        marginBottom: 1
      },
      React.createElement(
        Box,
        { flexDirection: 'row', justifyContent: 'space-between', marginBottom: 1 },
        React.createElement(Text, { bold: true, color: 'gray', width: '8%' }, 'NO.'),
        React.createElement(Text, { bold: true, color: 'gray', width: '12%' }, 'PROTOCOL'),
        React.createElement(Text, { bold: true, color: 'gray', width: '22%' }, 'SOURCE'),
        React.createElement(Text, { bold: true, color: 'gray', width: '22%' }, 'DESTINATION'),
        React.createElement(Text, { bold: true, color: 'gray', width: '36%' }, 'INFO')
      ),
      filteredPackets.length === 0
        ? React.createElement(
            Text,
            { color: 'gray' },
            hasPackets ? 'No packets match the active filter.' : 'No packets.'
          )
        : null,
      filteredPackets.slice(0, 8).map((pkt, idx) => {
        const isSelected = selectedPacket && pkt.index === selectedPacket.index;
        const protoColor = getProtocolColor(pkt.protocol);

        return React.createElement(
          Box,
          { key: pkt.index, flexDirection: 'row', justifyContent: 'space-between' },
          React.createElement(
            Text,
            { color: isSelected ? 'cyan' : 'white', bold: isSelected, width: '8%' },
            `${isSelected ? '▶' : ' '}${pkt.index}`
          ),
          React.createElement(
            Text,
            { color: protoColor, bold: true, width: '12%' },
            pkt.protocol
          ),
          React.createElement(
            Text,
            { color: 'white', width: '22%' },
            pkt.src.substring(0, 20)
          ),
          React.createElement(
            Text,
            { color: 'white', width: '22%' },
            pkt.dst.substring(0, 20)
          ),
          React.createElement(
            Text,
            { color: 'yellow', width: '36%' },
            pkt.summary.substring(0, 36)
          )
        );
      })
    ),

    // Bottom Split Pane: Dissection Tree + Hex Dump
    React.createElement(
      Box,
      { flexDirection: 'row', width: '100%' },

      // Bottom-Left: Protocol Layer Tree
      React.createElement(
        Box,
        {
          flexDirection: 'column',
          width: '50%',
          borderStyle: 'single',
          borderColor: 'cyan',
          paddingX: 1
        },
        React.createElement(Text, { bold: true, color: 'cyan', marginBottom: 1 }, 'PROTOCOL LAYER DISSECTION TREE'),
        selectedPacket ? React.createElement(
          Box,
          { flexDirection: 'column' },
          React.createElement(Text, { color: 'white' }, `▾ Frame ${selectedPacket.index}: ${selectedPacket.length} bytes captured`),
          selectedPacket.layers.ethernet && React.createElement(
            Text,
            { color: 'gray' },
            `  ▾ Ethernet II, Src: ${selectedPacket.layers.ethernet.srcMac}, Dst: ${selectedPacket.layers.ethernet.dstMac}`
          ),
          selectedPacket.layers.ip && React.createElement(
            Text,
            { color: 'white' },
            `    ▾ Internet Protocol v4, Src: ${selectedPacket.layers.ip.srcIp}, Dst: ${selectedPacket.layers.ip.dstIp} (TTL ${selectedPacket.layers.ip.ttl})`
          ),
          selectedPacket.layers.transport && React.createElement(
            Text,
            { color: 'cyan' },
            `      ▾ ${selectedPacket.layers.ip?.protoName || 'Transport'}, Src Port: ${selectedPacket.layers.transport.srcPort}, Dst Port: ${selectedPacket.layers.transport.dstPort}`
          ),
          selectedPacket.layers.app && React.createElement(
            Text,
            { color: 'green', bold: true },
            `        ▾ ${selectedPacket.protocol} Application Payload: ${JSON.stringify(selectedPacket.layers.app)}`
          )
        ) : React.createElement(Text, { color: 'gray' }, 'No packet selected')
      ),

      // Bottom-Right: Hex / ASCII Dump
      React.createElement(
        Box,
        {
          flexDirection: 'column',
          width: '50%',
          borderStyle: 'single',
          borderColor: 'gray',
          paddingX: 1,
          marginLeft: 1
        },
        React.createElement(Text, { bold: true, color: 'yellow', marginBottom: 1 }, 'RAW HEX & ASCII DUMP'),
        React.createElement(
          Text,
          { color: 'gray' },
          hexDumpText
        )
      )
    ),

    // Status Footer
    React.createElement(
      Box,
      { paddingX: 1, marginTop: 1 },
      React.createElement(Text, { color: 'cyan' }, `Status: ${statusMessage}`)
    )
  );
}
