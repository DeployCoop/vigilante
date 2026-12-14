import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import { getVigilanteEvidenceDir, getHostEvidenceDir, sanitizePathComponent, ensureVigilanteConfig, resolvePathInside, assertPathStrictlyInside } from './config.js';
import { autoSignIfConfigured, verifyFileSignature } from './gpg.js';
import { ARTIFACT_VOLATILITY_MAP, classifyAttackVector, generateNistIncidentRecord } from './nist.js';
import { logger } from '../utils/logger.js';

/**
 * Save an evidence file into $XDG_CONFIG_HOME/vigilante/evidence/<network_cidr>/<host_ip>/<fileName>
 * If GPG is configured, automatically creates a detached signature <fileName>.asc alongside it
 * @param {string} networkCidr e.g. "10.0.1.0/24"
 * @param {string} hostIp e.g. "10.0.1.5"
 * @param {string} fileName e.g. "mtr.xml", "tls_certificates.pem", "ping.json"
 * @param {string|Object} content Text content or JSON serializable object
 * @returns {Promise<{ filePath: string, signaturePath?: string, isSigned: boolean, signerKeyId?: string }>}
 */
export async function saveEvidenceFile(networkCidr, hostIp, fileName, content) {
  await ensureVigilanteConfig();
  const hostDir = getHostEvidenceDir(networkCidr, hostIp);
  await fs.mkdir(hostDir, { recursive: true, mode: 0o700 });

  const safeFileName = path.basename(fileName);
  const filePath = path.join(hostDir, safeFileName);

  const dataStr = typeof content === 'string'
    ? content
    : JSON.stringify(content, null, 2);

  await fs.writeFile(filePath, dataStr, { mode: 0o600, encoding: 'utf8' });
  await fs.chmod(filePath, 0o600).catch(() => {});
  logger.info('EVIDENCE:SAVE', `Saved evidence artifact: ${filePath} (${dataStr.length} bytes)`);

  // Automatically sign if GPG is configured
  let signatureInfo = { isSigned: false };
  if (!safeFileName.endsWith('.asc') && !safeFileName.endsWith('.sig')) {
    try {
      signatureInfo = await autoSignIfConfigured(filePath);
      if (signatureInfo.isSigned) {
        logger.info('EVIDENCE:GPG_SIGN', `Signed ${safeFileName} with key ${signatureInfo.keyId}`);
      }
    } catch (err) {
      logger.warn('EVIDENCE:GPG_SIGN_ERR', `Could not sign ${safeFileName}: ${err.message}`);
    }
  }

  return {
    filePath,
    signaturePath: signatureInfo.signaturePath || null,
    isSigned: !!signatureInfo.isSigned,
    signerKeyId: signatureInfo.keyId || null
  };
}

/**
 * Save a complete triage evidence bundle for a host adhering to NIST SP 800-61 Rev. 2 & RFC 3227
 * @param {string} networkCidr
 * @param {string} hostIp
 * @param {Object} bundle Object containing diagnostic results
 * @returns {Promise<Object>} Summary of saved evidence
 */
export async function saveTriageBundle(networkCidr, hostIp, bundle = {}) {
  await ensureVigilanteConfig();
  const hostDir = getHostEvidenceDir(networkCidr, hostIp);
  await fs.mkdir(hostDir, { recursive: true });

  const savedFiles = [];
  const timestamp = new Date().toISOString();

  // 1. Ping evidence (NIST Volatility Rank 3)
  if (bundle.ping) {
    const res = await saveEvidenceFile(networkCidr, hostIp, 'ping.json', bundle.ping);
    savedFiles.push({
      name: 'ping.json',
      path: res.filePath,
      type: 'ICMP Latency',
      volatilityRank: ARTIFACT_VOLATILITY_MAP['ping.json']?.rank || 3,
      volatilityLevel: ARTIFACT_VOLATILITY_MAP['ping.json']?.volatilityName || 'Network State',
      isSigned: res.isSigned,
      signaturePath: res.signaturePath
    });
  }

  // 2. MTR / Trace evidence (NIST Volatility Rank 3)
  if (bundle.mtr) {
    const res = await saveEvidenceFile(networkCidr, hostIp, 'mtr.txt', bundle.mtr.output || bundle.mtr);
    savedFiles.push({
      name: 'mtr.txt',
      path: res.filePath,
      type: 'Route Path & Loss',
      volatilityRank: ARTIFACT_VOLATILITY_MAP['mtr.txt']?.rank || 3,
      volatilityLevel: ARTIFACT_VOLATILITY_MAP['mtr.txt']?.volatilityName || 'Network Routing State',
      isSigned: res.isSigned,
      signaturePath: res.signaturePath
    });
  }

  // 3. DNS evidence (NIST Volatility Rank 3)
  if (bundle.dns) {
    const res = await saveEvidenceFile(networkCidr, hostIp, 'dns_records.json', bundle.dns);
    savedFiles.push({
      name: 'dns_records.json',
      path: res.filePath,
      type: 'DNS Records & PTR',
      volatilityRank: ARTIFACT_VOLATILITY_MAP['dns_records.json']?.rank || 3,
      volatilityLevel: ARTIFACT_VOLATILITY_MAP['dns_records.json']?.volatilityName || 'DNS Cache Sockets',
      isSigned: res.isSigned,
      signaturePath: res.signaturePath
    });
  }

  // 4. TLS Certificates evidence (NIST Volatility Rank 3)
  if (bundle.tls) {
    const res = await saveEvidenceFile(networkCidr, hostIp, 'tls_certificates.pem', bundle.tls.output || bundle.tls);
    savedFiles.push({
      name: 'tls_certificates.pem',
      path: res.filePath,
      type: 'TLS Certificate Chain',
      volatilityRank: ARTIFACT_VOLATILITY_MAP['tls_certificates.pem']?.rank || 3,
      volatilityLevel: ARTIFACT_VOLATILITY_MAP['tls_certificates.pem']?.volatilityName || 'Active TLS Ingress Socket',
      isSigned: res.isSigned,
      signaturePath: res.signaturePath
    });
  }

  // 5. HTTP Headers & Banners evidence (NIST Volatility Rank 4)
  if (bundle.http) {
    const res = await saveEvidenceFile(networkCidr, hostIp, 'http_headers.txt', bundle.http.output || bundle.http);
    savedFiles.push({
      name: 'http_headers.txt',
      path: res.filePath,
      type: 'HTTP Headers & Security Tokens',
      volatilityRank: ARTIFACT_VOLATILITY_MAP['http_headers.txt']?.rank || 4,
      volatilityLevel: ARTIFACT_VOLATILITY_MAP['http_headers.txt']?.volatilityName || 'Application Worker Process State',
      isSigned: res.isSigned,
      signaturePath: res.signaturePath
    });
  }

  // 6. ARP / Neighbors evidence (NIST Volatility Rank 3)
  if (bundle.arp) {
    const res = await saveEvidenceFile(networkCidr, hostIp, 'arp_neighbors.json', bundle.arp);
    savedFiles.push({
      name: 'arp_neighbors.json',
      path: res.filePath,
      type: 'Kernel ARP & Neighbor Table',
      volatilityRank: ARTIFACT_VOLATILITY_MAP['arp_neighbors.json']?.rank || 3,
      volatilityLevel: ARTIFACT_VOLATILITY_MAP['arp_neighbors.json']?.volatilityName || 'Kernel ARP Table',
      isSigned: res.isSigned,
      signaturePath: res.signaturePath
    });
  }

  // 7. Benchmark evidence
  if (bundle.benchmark) {
    const res = await saveEvidenceFile(networkCidr, hostIp, 'benchmark.txt', bundle.benchmark.output || bundle.benchmark);
    savedFiles.push({
      name: 'benchmark.txt',
      path: res.filePath,
      type: 'HTTP Load & Concurrency',
      volatilityRank: 4,
      volatilityLevel: 'Process Benchmark',
      isSigned: res.isSigned,
      signaturePath: res.signaturePath
    });
  }

  // 8. Auto-generate and sign NIST Incident Record (NIST SP 800-61 Section 3.2)
  const detectedVector = classifyAttackVector({
    arp: bundle.arp,
    http: bundle.http,
    message: bundle.metadata?.reason || ''
  });

  const nistRecord = generateNistIncidentRecord({
    network: networkCidr,
    host: hostIp,
    detectedAt: timestamp,
    attackVector: detectedVector,
    functionalImpact: bundle.arp?.hasCollision ? 'HIGH' : 'MEDIUM',
    informationImpact: bundle.arp?.hasCollision ? 'PRIVACY_BREACH' : 'NONE',
    recoverabilityEffort: 'REGULAR',
    artifacts: savedFiles,
    rootCause: bundle.arp?.hasCollision
      ? 'Suspected ARP Gateway Impersonation / Adversary-In-The-Middle (MITM)'
      : 'Live diagnostic triage capture'
  });

  const nistRes = await saveEvidenceFile(networkCidr, hostIp, 'nist_incident_record.json', nistRecord);
  savedFiles.push({
    name: 'nist_incident_record.json',
    path: nistRes.filePath,
    type: 'NIST SP 800-61 Rev. 2 Incident Manifest',
    volatilityRank: 5,
    volatilityLevel: 'NIST Incident Record',
    isSigned: nistRes.isSigned,
    signaturePath: nistRes.signaturePath
  });

  // 9. Triage summary index (NIST Volatility Rank 5)
  const summary = {
    standard: 'NIST SP 800-61 Rev. 2 / RFC 3227',
    network: networkCidr,
    host: hostIp,
    capturedAt: timestamp,
    // Counted AFTER the NIST record exists, and +1 for this summary
    // itself: the previous order stamped the count before the summary
    // and NIST artifacts were appended, undercounting the bundle by 2.
    totalArtifacts: savedFiles.length + 1,
    volatilityOrderApplied: true,
    artifacts: savedFiles,
    metadata: bundle.metadata || {}
  };

  const summaryRes = await saveEvidenceFile(networkCidr, hostIp, 'triage_summary.json', summary);
  savedFiles.push({
    name: 'triage_summary.json',
    path: summaryRes.filePath,
    type: 'IR Triage Summary Index',
    volatilityRank: 5,
    volatilityLevel: 'Authoritative Chain-of-Custody Index',
    isSigned: summaryRes.isSigned,
    signaturePath: summaryRes.signaturePath
  });

  logger.info('EVIDENCE:TRIAGE_BUNDLE', `Completed NIST SP 800-61 triage bundle for ${hostIp} in ${networkCidr} (${savedFiles.length} artifacts)`);
  return {
    hostDir,
    network: networkCidr,
    host: hostIp,
    timestamp,
    nistIncidentId: nistRecord.incidentId,
    nistAttackVector: detectedVector.name,
    nistSeverity: nistRecord.prioritization.severity,
    artifacts: savedFiles
  };
}

/**
 * List all saved evidence in the evidence vault categorized by network and host
 * Hierarchy: EvidenceVault -> Networks -> Hosts -> Evidence Files
 * @returns {Promise<Array<Object>>}
 */
/**
 * Verify a detached signature for one evidence artifact (R41). Presence of
 * a .asc/.sig file proves nothing by itself — the old code reported
 * isSigned: true from mere presence, so a forged signature file made
 * tampered evidence look signed. This cryptographically verifies via
 * verifyFileSignature (no gnupgHome option, so the configured keyring from
 * config.gpg is used) and returns isSigned true only on a valid signature.
 * Verification failure is silent-by-design: an unverifiable artifact is
 * simply reported unsigned, without log spam per listing.
 * @param {string} filePath
 * @param {string|null} signaturePath
 * @returns {Promise<{ isSigned: boolean, signaturePath: string|null, signaturePresent: boolean }>}
 */
async function verifyArtifactSignature(filePath, signaturePath) {
  if (!signaturePath) {
    return { isSigned: false, signaturePath: null, signaturePresent: false };
  }
  try {
    const result = await verifyFileSignature(filePath, signaturePath);
    return {
      isSigned: result.success === true && result.isValid === true,
      signaturePath,
      signaturePresent: true
    };
  } catch {
    return { isSigned: false, signaturePath, signaturePresent: true };
  }
}

export async function listEvidenceVault() {
  await ensureVigilanteConfig();
  const baseDir = getVigilanteEvidenceDir();
  const vault = [];

  try {
    const netEntries = await fs.readdir(baseDir, { withFileTypes: true });

    for (const netEntry of netEntries) {
      if (!netEntry.isDirectory()) continue;
      const netDirName = netEntry.name;
      const netPath = path.join(baseDir, netDirName);
      const networkCidr = netDirName.replace(/_/g, '/');

      const hostEntries = await fs.readdir(netPath, { withFileTypes: true });
      const hosts = [];

      for (const hostEntry of hostEntries) {
        if (!hostEntry.isDirectory()) continue;
        const hostIp = hostEntry.name.replace(/_/g, '.');
        const hostPath = path.join(netPath, hostEntry.name);

        const files = await fs.readdir(hostPath);
        const artifacts = [];
        const ascFiles = new Set(files.filter(f => f.endsWith('.asc') || f.endsWith('.sig')));

        for (const file of files) {
          if (file.endsWith('.asc') || file.endsWith('.sig')) continue;
          const filePath = path.join(hostPath, file);
          const signaturePath = ascFiles.has(`${file}.asc`) ? path.join(hostPath, `${file}.asc`) : (ascFiles.has(`${file}.sig`) ? path.join(hostPath, `${file}.sig`) : null);
          try {
            const stats = await fs.stat(filePath);
            // isSigned requires a cryptographically valid signature (R41),
            // not mere .asc/.sig presence.
            const signature = await verifyArtifactSignature(filePath, signaturePath);
            artifacts.push({
              name: file,
              path: filePath,
              sizeBytes: stats.size,
              mtime: stats.mtime,
              isSigned: signature.isSigned,
              signaturePresent: signature.signaturePresent,
              signaturePath: signature.signaturePath
            });
          } catch {
            // Ignore stat errors
          }
        }

        hosts.push({
          hostIp,
          hostDir: hostPath,
          artifactCount: artifacts.length,
          artifacts: artifacts.sort((a, b) => b.mtime - a.mtime),
          lastCaptured: artifacts.length > 0 ? artifacts[0].mtime : null
        });
      }

      vault.push({
        networkCidr,
        networkDir: netPath,
        hostCount: hosts.length,
        hosts: hosts.sort((a, b) => (b.lastCaptured || 0) - (a.lastCaptured || 0))
      });
    }
  } catch (err) {
    logger.warn('EVIDENCE:LIST', `Failed to read evidence vault: ${err.message}`);
  }

  return vault;
}

/**
 * List evidence artifacts for a specific network and host
 * @param {string} networkCidr
 * @param {string} hostIp
 * @returns {Promise<Array<Object>>}
 */
export async function listHostEvidence(networkCidr, hostIp) {
  const hostDir = getHostEvidenceDir(networkCidr, hostIp);
  const artifacts = [];

  try {
    const files = await fs.readdir(hostDir);
    const ascFiles = new Set(files.filter(f => f.endsWith('.asc') || f.endsWith('.sig')));

    for (const file of files) {
      if (file.endsWith('.asc') || file.endsWith('.sig')) continue;
      const filePath = path.join(hostDir, file);
      const signaturePath = ascFiles.has(`${file}.asc`) ? path.join(hostDir, `${file}.asc`) : (ascFiles.has(`${file}.sig`) ? path.join(hostDir, `${file}.sig`) : null);
      const stats = await fs.stat(filePath);
      // isSigned requires a cryptographically valid signature (R41),
      // not mere .asc/.sig presence.
      const signature = await verifyArtifactSignature(filePath, signaturePath);
      artifacts.push({
        name: file,
        path: filePath,
        sizeBytes: stats.size,
        mtime: stats.mtime,
        isSigned: signature.isSigned,
        signaturePresent: signature.signaturePresent,
        signaturePath: signature.signaturePath
      });
    }
  } catch {
    // Directory might not exist yet
  }

  return artifacts.sort((a, b) => b.mtime - a.mtime);
}

/**
 * Read content of an evidence file by path or target object
 * @param {string|Object} target - File path string or object containing filePath/path
 * @returns {Promise<string>} The file content. The path is contained inside
 * the evidence vault (R41): reads outside the vault — absolute paths,
 * `..` escapes, symlinks out — are rejected, matching readEvidenceFile's
 * containment. Only callers in this codebase pass vault-internal paths.
 */
export async function readEvidenceContent(target) {
  const targetPath = typeof target === 'string' ? target : (target?.filePath || target?.path);
  if (!targetPath || typeof targetPath !== 'string') {
    throw new Error('readEvidenceContent requires a file path');
  }
  const contained = resolvePathInside(getVigilanteEvidenceDir(), targetPath);
  // R41: lexical containment does not stop a symlink inside the vault
  // pointing out — verify the real path too.
  const [realBase, realTarget] = await Promise.all([fs.realpath(getVigilanteEvidenceDir()), fs.realpath(contained)]);
  if (realTarget !== realBase && !realTarget.startsWith(realBase + path.sep)) {
    throw new Error('Evidence path escapes the evidence vault (symlink)');
  }
  return await fs.readFile(realTarget, 'utf8');
}

/**
 * Read content of an evidence file by network, host, and filename
 * @param {string} networkCidr
 * @param {string} hostIp
 * @param {string} fileName
 * @returns {Promise<string>}
 */
export async function readEvidenceFile(networkCidr, hostIp, fileName) {
  // Mirror saveEvidenceFile: only a bare filename inside the host evidence
  // directory may be read — never a caller-supplied relative/absolute path.
  const targetPath = resolvePathInside(getHostEvidenceDir(networkCidr, hostIp), path.basename(fileName));
  const [realBase, realTarget] = await Promise.all([fs.realpath(getVigilanteEvidenceDir()), fs.realpath(targetPath)]);
  if (!realTarget.startsWith(realBase + path.sep)) {
    throw new Error('Evidence path escapes the evidence vault (symlink)');
  }
  return await fs.readFile(realTarget, 'utf8');
}

/**
 * Delete host evidence directory
 * @param {string} networkCidr
 * @param {string} hostIp
 */
export async function deleteHostEvidence(networkCidr, hostIp) {
  const hostDir = getHostEvidenceDir(networkCidr, hostIp);
  // Never recursively delete the evidence root itself or anything outside it.
  assertPathStrictlyInside(getVigilanteEvidenceDir(), hostDir);
  await fs.rm(hostDir, { recursive: true, force: true });
  logger.info('EVIDENCE:DELETE', `Deleted evidence for ${hostIp} in ${networkCidr}`);
}
