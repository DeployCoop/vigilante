import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import { getVigilanteNmapsDir, ensureVigilanteConfig } from './config.js';
import { logger } from '../utils/logger.js';
import {
  collectSavedScanFiles,
  attachListingMeta,
  resolveContainedRealPath,
  MAX_SCAN_FILE_BYTES
} from './nmap.js';
import { parseNmapXml as nastymapParse } from './nastymap/parser.js';
import { generateTopology } from './nastymap/topology.js';
import { compareNmapScans } from './nastymap/diff.js';
import { generateHeadlessSvg, generateHtmlReport } from './nastymap/exporter.js';
import { geocodeIp } from './nastymap/geoip.js';

export {
  generateTopology,
  compareNmapScans,
  generateHeadlessSvg,
  generateHtmlReport,
  geocodeIp
};

/**
 * Robust XML parser specifically tailored for Nmap XML output powered by NastyMap
 * @param {string} xmlContent
 * @param {string} [filename='']
 * @returns {Object} Structured Nmap scan report
 */
export function parseNmapXml(xmlContent, filename = '') {
  if (!xmlContent || typeof xmlContent !== 'string') {
    return {
      isValid: false,
      error: 'Empty or invalid XML content',
      filename,
      hosts: [],
      runStats: {}
    };
  }

  try {
    const parsed = nastymapParse(xmlContent, filename);
    if (!parsed.isValid) {
      return parsed;
    }

    const hosts = (parsed.hosts || []).map((h) => {
      const ports = (h.ports || []).map((p) => ({
        port: p.portid,
        portid: p.portid,
        protocol: p.protocol,
        state: p.state,
        reason: p.reason || '',
        service: p.service?.name || 'unknown',
        product: p.service?.product || '',
        version: p.service?.version || '',
        extraInfo: p.service?.extrainfo || '',
        // B-54: keep every CPE (cpes[]); cpe stays as first for compat.
        cpes: p.service?.cpe ? (Array.isArray(p.service.cpe) ? [...p.service.cpe] : [p.service.cpe]) : [],
        cpe: p.service?.cpe ? (Array.isArray(p.service.cpe) ? p.service.cpe[0] : p.service.cpe) : null,
        scripts: p.scripts || []
      }));

      const openPorts = ports.filter((p) => p.state === 'open');
      // B-54: OS matches sorted by accuracy so bestOsMatch is the best.
      const osMatches = (h.osMatch || []).map((m) => ({
        name: m.name,
        accuracy: m.accuracy,
        line: m.line || ''
      })).sort((a, b) => (Number(b.accuracy) || 0) - (Number(a.accuracy) || 0));
      // Host scripts if the underlying parser ever exposes them (it does
      // not today — nastymap/parser.js drops <hostscript>; flagged for the
      // nastymap owner). Counted in totalScripts when present (B-54).
      const rawHostScripts = h.hostScripts || h.hostscript || h.scripts || [];
      const hostScripts = Array.isArray(rawHostScripts) ? rawHostScripts : [rawHostScripts];

      return {
        ...h,
        ip: h.id,
        macVendor: h.vendor,
        ports,
        openPorts,
        openPortsCount: openPorts.length,
        osMatches,
        hostScripts,
        bestOsMatch: osMatches.length > 0 ? osMatches[0] : null,
        status: {
          state: h.status?.state || (h.isUp ? 'up' : 'down'),
          reason: h.status?.reason || '',
          latency: h.latencyMs !== undefined ? `${h.latencyMs}ms` : null
        }
      };
    });

    const totalOpenPorts = hosts.reduce((acc, h) => acc + h.openPortsCount, 0);
    const totalPortScripts = hosts.reduce((acc, h) => acc + (h.ports || []).reduce((pAcc, p) => pAcc + (p.scripts?.length || 0), 0), 0);
    const totalHostScripts = hosts.reduce((acc, h) => acc + (h.hostScripts?.length || 0), 0);
    const totalScripts = totalPortScripts + totalHostScripts;
    const isCidr = parsed.target.includes('/') || hosts.length > 1 || (parsed.runStats?.hosts?.total && parsed.runStats.hosts.total > 1);

    return {
      ...parsed,
      hosts,
      liveHosts: hosts.filter((h) => h.isUp),
      totalOpenPorts,
      totalScripts,
      totalPortScripts,
      totalHostScripts,
      isCidr,
      summary: isCidr
        ? `${hosts.filter((h) => h.isUp).length} active hosts (${totalOpenPorts} open ports, ${totalScripts} script findings)`
        : `${totalOpenPorts} open ports on ${parsed.target} (${totalScripts} script findings)`
    };
  } catch (err) {
    logger.error('NMAP_XML:PARSE_ERROR', `Failed to parse XML with NastyMap: ${err.message}`, err);
    return {
      isValid: false,
      error: err.message,
      filename,
      hosts: [],
      runStats: {}
    };
  }
}

/**
 * List all saved Nmap XML reports in $XDG_CONFIG_HOME/vigilante/nmaps/
 * @returns {Promise<Array<Object>>}
 */
export async function listSavedXmlScans(options = {}) {
  await ensureVigilanteConfig();
  const nmapsDir = getVigilanteNmapsDir();
  // B-21/B-16/B-54: stat-first bounded listing; oversize, symlink-escape,
  // unreadable, and invalid scans are reported in .skipped, not dropped.
  const listing = await collectSavedScanFiles(nmapsDir, ['.xml'], options);
  const xmlScans = [];
  const skipped = [...listing.skipped];
  for (const { file, filePath, stats } of listing.entries) {
    try {
      const content = await fs.readFile(filePath, 'utf8');
      const parsed = parseNmapXml(content, file);
      if (parsed.isValid) {
        xmlScans.push({
          ...parsed,
          id: file.replace(/\.xml$/, ''),
          filePath,
          sizeBytes: stats.size,
          mtime: stats.mtime,
          createdAt: stats.birthtime || stats.mtime
        });
      } else {
        skipped.push({ file, error: parsed.error || 'invalid XML scan' });
      }
    } catch (err) {
      skipped.push({ file, error: err.message });
      logger.warn('NMAP_XML:LIST', `Failed to parse XML scan ${file}: ${err.message}`);
    }
  }
  return attachListingMeta(xmlScans, { ...listing, skipped, truncated: listing.truncated || skipped.length > listing.skipped.length });
}

/**
 * Read and parse a single XML scan report by path
 * @param {string} filePath
 * @returns {Promise<Object>}
 */
export async function readXmlScan(filePath) {
  // Saved XML scans live in the XDG nmaps directory. MCP diff/topology
  // handlers forward caller-supplied names here when a listing lookup
  // misses, so an uncontained path would be an arbitrary file read.
  const targetPath = await resolveContainedRealPath(getVigilanteNmapsDir(), filePath);
  const stats = await fs.stat(targetPath);
  if (stats.size > MAX_SCAN_FILE_BYTES) {
    throw new Error(`Scan file too large to read (${stats.size} bytes > ${MAX_SCAN_FILE_BYTES} cap)`);
  }
  const content = await fs.readFile(targetPath, 'utf8');
  return parseNmapXml(content, path.basename(targetPath));
}
