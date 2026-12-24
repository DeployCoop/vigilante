/**
 * NastyMap Topology Graph Engine
 * Generates multi-layout graph topologies (Force 2D, Radial, Traceroute Hop Tree, Subnet Clusters).
 */

import fsSync from 'node:fs';
import path from 'node:path';
import { getVigilanteDossiersDir, resolvePathInside } from '../config.js';

function getSubnetFromIp(ip) {
  if (!ip || ip.includes(':')) return 'IPv6 / Other';
  const parts = ip.split('.');
  if (parts.length >= 3) {
    return `${parts[0]}.` + `${parts[1]}.` + `${parts[2]}.0/24`;
  }
  return 'Unknown Subnet';
}

function getOsColor(osFamily) {
  const fam = (osFamily || '').toLowerCase();
  if (fam.includes('linux') || fam.includes('ubuntu') || fam.includes('debian')) return '#22c55e'; // Green
  if (fam.includes('windows') || fam.includes('microsoft')) return '#0ea5e9'; // Cyan/Blue
  if (fam.includes('mac') || fam.includes('apple') || fam.includes('ios') || fam.includes('darwin')) return '#a855f7'; // Purple
  if (fam.includes('cisco') || fam.includes('router') || fam.includes('switch')) return '#f59e0b'; // Amber
  if (fam.includes('bsd')) return '#ef4444'; // Red
  if (fam.includes('android')) return '#10b981'; // Emerald
  return '#94a3b8'; // Slate/Gray
}

/**
 * Generate a full topology graph from an Nmap scan.
 * @param {Object} scan Structured NmapRun object
 * @param {Object} [options]
 * @returns {Object} TopologyGraph { nodes: [], links: [], subnets: [] }
 */
export function generateTopology(scan, options = {}) {
  scan = scan && typeof scan === 'object' ? scan : { hosts: [] };
  options = options && typeof options === 'object' ? options : {};
  const width = Number.isFinite(Number(options.width)) && Number(options.width) > 0 ? Number(options.width) : 1200;
  const height = Number.isFinite(Number(options.height)) && Number(options.height) > 0 ? Number(options.height) : 800;
  const layout = options.layout || 'force2d';
  const nodesMap = new Map();
  const linksMap = new Map();
  const subnetsSet = new Set();

  // 1. Create Scanner Origin Node
  const scannerNodeId = 'scanner-origin';
  const scannerNode = {
    id: scannerNodeId,
    label: 'Nmap Scanner (Local)',
    ip: '127.0.0.1',
    hostname: 'nmap-scanner',
    nodeType: 'scanner',
    status: 'up',
    osFamily: 'Local Host',
    osName: 'Scanner Host',
    deviceType: 'security scanner',
    openPorts: [],
    openPortDetails: [],
    latencyMs: 0,
    hopsAway: 0,
    subnet: '127.0.0.0/8',
    x: width / 2,
    y: height / 2,
    radius: 26,
    color: '#6366f1' // Indigo
  };
  nodesMap.set(scannerNodeId, scannerNode);

  // 2. Iterate through all hosts in scan
  for (const host of scan.hosts || []) {
    const ip = host.ipv4 || host.ipv6 || host.ip || host.id;
    const subnet = getSubnetFromIp(ip);
    subnetsSet.add(subnet);

    const openPorts = (host.ports || []).filter((p) => p.state === 'open').map((p) => p.portid || p.port);
    const openPortDetails = (host.ports || []).filter((p) => p.state === 'open');
    const hopsAway = host.distance || (host.trace?.hops ? host.trace.hops.length : 1);

    // B-73: duplicate IPs / a host id'd 'scanner-origin' must not clobber nodes.
    let nodeId = String(ip);
    if (nodesMap.has(nodeId)) {
      let n = 2;
      while (nodesMap.has(`${nodeId}#${n}`)) n++;
      nodeId = `${nodeId}#${n}`;
    }
    const hostNode = {
      id: nodeId,
      label: host.primaryHostname || host.hostname || ip,
      ip,
      hostname: host.primaryHostname || host.hostname,
      nodeType: host.deviceType === 'router' ? 'router' : 'host',
      status: (host.status?.state || host.status) === 'up' ? 'up' : 'down',
      osFamily: host.osFamily || 'Unknown',
      osName: host.primaryOs || 'Unknown OS',
      deviceType: host.deviceType || 'general purpose',
      openPorts,
      openPortDetails,
      latencyMs: host.latencyMs,
      hopsAway,
      subnet,
      hostRef: host,
      geolocation: host.geolocation,
      x: width / 2,
      y: height / 2,
      radius: Math.max(14, Math.min(24, 14 + openPorts.length)),
      color: getOsColor(host.osFamily)
    };

    // Load Dossier Intelligence if available (B-39: only a redacted
    // risk summary enters the graph — raw dossiers may hold secrets and
    // this graph is returned over MCP JSON unredacted).
    let dossier = null;
    let dossierError = null;
    const provided = options.dossiers instanceof Map
      ? options.dossiers.get(ip)
      : (options.dossiers && typeof options.dossiers === 'object' ? options.dossiers[ip] : undefined);
    if (provided !== undefined && provided !== null) {
      dossier = provided;
    } else if (typeof ip === 'string' && ip) {
      try {
        const dossiersDir = getVigilanteDossiersDir();
        const dFile = resolvePathInside(dossiersDir, `${ip.replace(/[^a-zA-Z0-9.-]/g, '_')}.json`);
        if (fsSync.existsSync(dFile)) {
          // Symlink escape check: real path must stay inside the dossiers dir.
          const realDir = fsSync.realpathSync(dossiersDir);
          const realFile = fsSync.realpathSync(dFile);
          if (realFile !== realDir && !realFile.startsWith(realDir + path.sep)) {
            dossierError = 'dossier path escapes dossiers directory';
          } else {
            dossier = JSON.parse(fsSync.readFileSync(realFile, 'utf8'));
          }
        }
      } catch (err) {
        dossierError = err.message;
      }
    }

    if (dossierError) {
      hostNode.riskScore = null;
      hostNode.riskTier = 'UNKNOWN';
      hostNode.dossierError = dossierError;
    } else if (dossier) {
      const score = Number(dossier.riskScore);
      const tier = typeof dossier.riskTier === 'string' && dossier.riskTier ? dossier.riskTier : null;
      if (!Number.isFinite(score) || !tier) {
        hostNode.riskScore = null;
        hostNode.riskTier = 'UNKNOWN';
        hostNode.dossierError = 'malformed dossier: missing riskScore/riskTier';
      } else {
        hostNode.riskScore = score;
        hostNode.riskTier = tier;
        hostNode.riskColor = typeof dossier.riskColor === 'string' ? dossier.riskColor : undefined;
        hostNode.dossierSummary = { riskScore: score, riskTier: tier };
        if (tier === 'CRITICAL') {
          hostNode.color = '#ef4444';
          hostNode.isCritical = true;
        } else if (tier === 'HIGH') {
          hostNode.color = '#f97316';
        } else if (tier === 'MEDIUM') {
          hostNode.color = '#eab308';
        }
      }
    }

    nodesMap.set(nodeId, hostNode);

    // 3. Connect Traceroute Hops or Subnet links
    if (host.trace && host.trace.hops && host.trace.hops.length > 0) {
      let prevHopId = scannerNodeId;
      for (const hop of host.trace.hops) {
        const hopId = `hop:${hop.ipaddr || hop.ttl}`;
        if (!nodesMap.has(hopId)) {
          const hopNode = {
            id: hopId,
            label: hop.host || hop.ipaddr || `Hop ${hop.ttl}`,
            ip: hop.ipaddr,
            hostname: hop.host,
            nodeType: 'hop',
            status: 'up',
            osFamily: 'Router/Gateway',
            osName: 'Intermediate Hop',
            deviceType: 'router',
            openPorts: [],
            openPortDetails: [],
            latencyMs: hop.rtt ? parseFloat(hop.rtt) : undefined,
            hopsAway: hop.ttl,
            subnet: getSubnetFromIp(hop.ipaddr),
            x: width / 2,
            y: height / 2,
            radius: 12,
            color: '#f59e0b' // Amber
          };
          nodesMap.set(hopId, hopNode);
        }

        const linkKey = `${prevHopId}->${hopId}`;
        if (!linksMap.has(linkKey)) {
          linksMap.set(linkKey, {
            id: linkKey,
            source: prevHopId,
            target: hopId,
            type: 'traceroute',
            rtt: hop.rtt ? parseFloat(hop.rtt) : undefined,
            label: hop.rtt ? `${hop.rtt}ms` : undefined
          });
        }
        prevHopId = hopId;
      }

      // Link final hop to target host
      if (prevHopId !== nodeId) {
        const finalLinkKey = `${prevHopId}->${nodeId}`;
        if (!linksMap.has(finalLinkKey)) {
          linksMap.set(finalLinkKey, {
            id: finalLinkKey,
            source: prevHopId,
            target: nodeId,
            type: 'traceroute'
          });
        }
      }
    } else {
      // Default direct link from scanner to host
      const directKey = `${scannerNodeId}->${nodeId}`;
      linksMap.set(directKey, {
        id: directKey,
        source: scannerNodeId,
        target: nodeId,
        type: 'subnet',
        label: subnet
      });
    }
  }

  // 3b. Potential lateral exposure (B-38): open admin ports suggest a
  // HYPOTHETICAL pivot surface — there is no traffic/auth evidence of
  // lateral movement, so links are labelled synthetic/hypothetical and
  // capped (complete bipartite graph is O(n^2) fabricated attack paths).
  const MAX_LATERAL_PER_SOURCE = 20;
  const MAX_LATERAL_TOTAL = 500;
  let lateralCount = 0;
  let lateralTruncated = 0;
  for (const [srcIp, srcNode] of nodesMap.entries()) {
    if (srcNode.nodeType === 'scanner' || srcNode.nodeType === 'hop') continue;
    const isVulnerable = (srcNode.openPorts || []).includes(445) || (srcNode.openPorts || []).includes(3389) || (Number.isFinite(srcNode.riskScore) && srcNode.riskScore >= 50);
    if (!isVulnerable) continue;
    let perSource = 0;
    for (const [dstIp, dstNode] of nodesMap.entries()) {
      if (srcIp === dstIp || dstNode.nodeType === 'scanner' || dstNode.nodeType === 'hop') continue;
      const dstPorts = dstNode.openPorts || [];
      if (!dstPorts.some(p => [22, 445, 3389, 8080].includes(p))) continue;
      if (perSource >= MAX_LATERAL_PER_SOURCE || lateralCount >= MAX_LATERAL_TOTAL) { lateralTruncated++; continue; }
      const attackKey = `lateral:${srcIp}->${dstIp}`;
      if (!linksMap.has(attackKey)) {
        linksMap.set(attackKey, {
          id: attackKey,
          source: srcIp,
          target: dstIp,
          type: 'potential-lateral-exposure',
          relationship: 'potential-lateral-exposure',
          technique: 'T1021.002',
          label: 'Potential lateral exposure (hypothetical, T1021.002)',
          synthetic: true,
          runner: 'none',
          style: 'dashed',
          color: '#dc2626'
        });
        perSource++;
        lateralCount++;
      }
    }
  }

  const nodes = Array.from(nodesMap.values());
  const links = Array.from(linksMap.values());

  // 4. Compute Layout Coordinates
  applyLayoutCoordinates(nodes, links, { layout, width, height });

  return {
    nodes,
    links,
    subnets: Array.from(subnetsSet),
    ...(lateralTruncated > 0 ? { lateralLinksTruncated: lateralTruncated } : {})
  };
}

/**
 * Calculates (x, y) coordinates for nodes according to chosen layout.
 */
function applyLayoutCoordinates(nodes, links, { layout, width, height }) {
  const centerX = width / 2;
  const centerY = height / 2;

  if (layout === 'radial') {
    // Concentric rings by hopsAway
    const scanner = nodes.find((n) => n.id === 'scanner-origin') || nodes[0];
    if (scanner) {
      scanner.x = centerX;
      scanner.y = centerY;
    }

    const otherNodes = nodes.filter((n) => n.id !== scanner?.id);
    const hopGroups = new Map();

    for (const node of otherNodes) {
      const hop = node.hopsAway || 1;
      if (!hopGroups.has(hop)) hopGroups.set(hop, []);
      hopGroups.get(hop).push(node);
    }

    const maxRadius = Math.min(width, height) * 0.42;
    const maxHop = Math.max(...Array.from(hopGroups.keys()), 1);

    for (const [hop, group] of hopGroups.entries()) {
      const ringRadius = (hop / maxHop) * maxRadius;
      const angleStep = (2 * Math.PI) / group.length;

      group.forEach((node, idx) => {
        const angle = idx * angleStep;
        node.x = centerX + ringRadius * Math.cos(angle);
        node.y = centerY + ringRadius * Math.sin(angle);
      });
    }
  } else if (layout === 'tree') {
    // Hierarchical top-down tree layout
    const levels = new Map();
    for (const node of nodes) {
      const level = node.hopsAway || 0;
      if (!levels.has(level)) levels.set(level, []);
      levels.get(level).push(node);
    }

    const sortedLevels = Array.from(levels.keys()).sort((a, b) => a - b);
    const levelHeight = (height - 120) / Math.max(sortedLevels.length - 1, 1);

    sortedLevels.forEach((lvl, rowIdx) => {
      const rowNodes = levels.get(lvl) || [];
      const colWidth = (width - 160) / (rowNodes.length + 1);

      rowNodes.forEach((node, colIdx) => {
        node.x = 80 + (colIdx + 1) * colWidth;
        node.y = 60 + rowIdx * levelHeight;
      });
    });
  } else {
    // Default 2D Radial / Force-directed layout
    const scanner = nodes.find((n) => n.id === 'scanner-origin') || nodes[0];
    if (scanner) {
      scanner.x = centerX;
      scanner.y = centerY;
    }

    const nonScanner = nodes.filter((n) => n.id !== scanner?.id);
    const total = nonScanner.length;
    const radius = Math.min(width, height) * 0.38;

    nonScanner.forEach((node, idx) => {
      const angle = (idx / (total || 1)) * 2 * Math.PI;
      // Stagger slightly by hop count for organic spread
      const hopOffset = ((node.hopsAway || 1) % 3) * 20;
      node.x = centerX + (radius + hopOffset) * Math.cos(angle);
      node.y = centerY + (radius + hopOffset) * Math.sin(angle);
    });
  }
}
