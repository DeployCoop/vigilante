/**
 * VIGILANTE HMAC Time-Stamped Evidence Bundle Exporter
 * ISO/IEC 27037-style forensic packaging, HMAC-signed time-stamp tokens,
 * Chain of Custody records, and self-contained offline verification scripts.
 *
 * NOT RFC 3161 and NOT court-admissible (R46): the "timestamp token" is a
 * JSON payload with an HMAC-SHA256 signature under a locally provisioned
 * key — there is no ASN.1/DER encoding, no X.509 TSA certificate, and no
 * trusted third-party Time-Stamp Authority. Do not present these bundles
 * as RFC 3161 timestamps or as court-admissible evidence until a real TSA
 * implementation exists. Function and manifest key names keep the legacy
 * `rfc3161` spelling for backward compatibility only.
 */

import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { getVigilanteEvidenceDir, requireTsaKey, resolveTsaKey } from './config.js';
import { logger } from '../utils/logger.js';

export const OID_SHA256 = '2.16.840.1.101.3.4.2.1';
export const OID_VIGILANTE_TSA_POLICY = '1.3.6.1.4.1.58284.1.1';

/**
 * Generate an HMAC-signed time-stamp token for an evidence aggregate hash.
 * This is NOT an RFC 3161 Time-Stamp Token: it is a JSON tstInfo payload
 * with an HMAC-SHA256 signature (self-issued, no ASN.1/DER, no TSA
 * certificate). The function name keeps the legacy `rfc3161` spelling for
 * backward compatibility; the returned token must not be described as an
 * RFC 3161 TST.
 * @param {string} dataHash SHA-256 hash of the evidence manifest
 * @param {Object} [options={}]
 * @returns {Object} HMAC time-stamp token (status, tstInfo, signature, pemFormatted)
 */
export function generateRfc3161Timestamp(dataHash, options = {}) {
  if (!dataHash || dataHash.length !== 64) {
    throw new Error('Valid 64-char SHA-256 dataHash required for HMAC time-stamp token');
  }

  const genTime = options.timestamp ? new Date(options.timestamp).toISOString() : new Date().toISOString();
  const serialNumber = options.serialNumber || crypto.randomBytes(8).toString('hex');
  const nonce = options.nonce || crypto.randomBytes(4).readUInt32BE(0);
  // Fail closed: a token signed with a source-shipped default key can be
  // re-minted by anyone, so refuse to issue one without a provisioned key.
  const secretKey = requireTsaKey(options.signingKey);

  const tstInfo = {
    version: 1,
    policy: OID_VIGILANTE_TSA_POLICY,
    messageImprint: {
      hashAlgorithm: OID_SHA256,
      hashedMessage: dataHash.toLowerCase()
    },
    serialNumber,
    genTime,
    accuracy: { seconds: 1, millis: 0, micros: 0 },
    nonce,
    tsa: 'CN=Vigilante HMAC Time-Stamp Authority (self-signed; not an RFC 3161 TSA)'
  };

  // Sign TSTInfo canonical representation
  const canonicalTstStr = JSON.stringify(tstInfo);
  const signature = crypto.createHmac('sha256', secretKey).update(canonicalTstStr).digest('hex');

  const pemFormatted = [
    '-----BEGIN VIGILANTE HMAC TIME-STAMP TOKEN-----',
    Buffer.from(JSON.stringify({ tstInfo, signature })).toString('base64').replace(/(.{64})/g, '$1\n'),
    '-----END VIGILANTE HMAC TIME-STAMP TOKEN-----'
  ].join('\n');

  return {
    status: 0, // 0 = granted
    tstInfo,
    signature,
    pemFormatted
  };
}

/**
 * Format the first 32 hex chars of a hash as a UUID (8-4-4-4-12).
 * @param {string} hex
 * @returns {string}
 */
function formatAsUuid(hex) {
  const h = hex.slice(0, 32);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20, 32)}`;
}

/**
 * Generate an ISO/IEC 27037 Legal Chain of Custody Record
 * @param {Object} caseMetadata
 * @param {string} [caseMetadata.evidenceHash] SHA-256 aggregate hash of the
 *   evidence items; when present the hardwareUUID is derived from it
 *   (SHA-256 of evidenceHash + seizure time), so the identifier is bound
 *   to the actual evidence content instead of being fabricated from the
 *   timestamp alone.
 * @returns {Object} Chain of Custody document
 */
export function generateChainOfCustodyRecord(caseMetadata = {}) {
  const caseNumber = caseMetadata.caseNumber || `CASE-${new Date().getFullYear()}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
  const seizureTime = caseMetadata.timestamp || new Date().toISOString();
  // R46: the old default was MD5(seizureTime) — a bare timestamp hash
  // presented as a hardware identity. Derive from the evidence content
  // hash when one is available; otherwise use a random UUID (an honest
  // stand-in, not a fabricated hardware identity). An explicitly supplied
  // hardwareUUID is still honored.
  const hardwareUUID = caseMetadata.hardwareUUID
    || (caseMetadata.evidenceHash
      ? formatAsUuid(crypto.createHash('sha256').update(`${caseMetadata.evidenceHash}|${seizureTime}`).digest('hex'))
      : crypto.randomUUID());

  return {
    standard: 'ISO/IEC 27037:2012',
    caseNumber,
    incidentTitle: caseMetadata.title || 'Security Incident Forensic Acquisition',
    investigator: {
      name: caseMetadata.investigatorName || 'Security Operations Incident Responder',
      id: caseMetadata.investigatorId || 'IR-AGENT-01',
      role: caseMetadata.investigatorRole || 'Digital Forensics & Incident Response (DFIR) Lead'
    },
    jurisdiction: caseMetadata.jurisdiction || 'Corporate Infosec Legal & Regulatory Compliance',
    seizureAuthority: caseMetadata.authority || 'Incident Response Policy Clause 4.2 / Warrant Authorization',
    seizureTimestamp: seizureTime,
    hardwareUUID,
    hardwareUUIDSource: caseMetadata.hardwareUUID ? 'operator-supplied' : (caseMetadata.evidenceHash ? 'derived-from-evidence-hash (not a hardware identity)' : 'random (not a hardware identity)'),
    custodyChain: [
      {
        action: 'ACQUISITION_AND_HASHING',
        actor: caseMetadata.investigatorName || 'IR-AGENT-01',
        timestamp: seizureTime,
        hashAlgorithm: 'SHA-256',
        notes: 'Forensic evidence acquired, sealed, and cryptographically stamped at source.'
      }
    ]
  };
}

/**
 * Generate self-contained verification scripts (Bash + Node.js) for external legal counsel
 */
function generateVerificationScripts(manifestFilename = 'evidence_manifest.json') {
  const bashScript = `#!/usr/bin/env bash
# Standalone HMAC Time-Stamp & Evidence Integrity Verifier
# NOTE: this bundle's timestamp token is a self-signed HMAC, not an
# RFC 3161 Time-Stamp Token (no ASN.1/DER, no TSA certificate).
set -e
echo "================================================================="
echo "  VIGILANTE STANDALONE FORENSIC EVIDENCE BUNDLE VERIFIER"
echo "  Standard: ISO/IEC 27037 / HMAC time-stamp (self-signed, not RFC 3161)"
echo "================================================================="

if [ ! -f "${manifestFilename}" ]; then
  echo "[-] ERROR: ${manifestFilename} not found in current directory."
  exit 1
fi

echo "[+] Parsing manifest and verifying item hashes..."
node verify_bundle.js
exit $?
`;

  const nodeScript = `import fs from 'node:fs';
import crypto from 'node:crypto';

console.log('[*] Verifying ISO/IEC 27037 Evidence Manifest and SHA-256 file hashes...');

const manifest = JSON.parse(fs.readFileSync('${manifestFilename}', 'utf8'));
let allValid = true;

for (const item of manifest.evidenceItems) {
  if (!fs.existsSync(item.filename)) {
    console.error('[-] MISSING EVIDENCE FILE: ' + item.filename);
    allValid = false;
    continue;
  }
  const content = fs.readFileSync(item.filename);
  const hash = crypto.createHash('sha256').update(content).digest('hex');
  if (hash.toLowerCase() === item.sha256.toLowerCase()) {
    console.log('  ✔ [PASS] ' + item.filename + ' (' + item.sha256.substring(0, 16) + '...)');
  } else {
    console.error('  ✖ [TAMPERED] ' + item.filename + ' expected: ' + item.sha256 + ', got: ' + hash);
    allValid = false;
  }
}

// Verify the HMAC time-stamp token (self-signed; NOT an RFC 3161 token —
// the manifest key keeps the legacy rfc3161Token spelling).
const expectedManifestHash = manifest.rfc3161Token.tstInfo.messageImprint.hashedMessage;
const itemsPayload = manifest.evidenceItems.map(i => i.sha256).sort().join('');
const computedPayloadHash = crypto.createHash('sha256').update(itemsPayload).digest('hex');

if (expectedManifestHash === computedPayloadHash) {
  console.log('[+] HMAC time-stamp token imprint matches evidence items.');
} else {
  console.error('[-] HMAC time-stamp token message imprint MISMATCH!');
  allValid = false;
}

// Verify the token's HMAC signature with the TSA key provisioned out-of-band
// (VIGILANTE_TSA_KEY). Without the key the token is unverifiable, and an
// unverifiable token must not be reported as verified.
const tsaKey = process.env.VIGILANTE_TSA_KEY;
if (!tsaKey) {
  console.error('[-] VIGILANTE_TSA_KEY is not set: HMAC time-stamp token signature cannot be verified.');
  allValid = false;
} else {
  const expectedSignature = crypto.createHmac('sha256', tsaKey)
    .update(JSON.stringify(manifest.rfc3161Token.tstInfo)).digest('hex');
  const _exp = Buffer.from(expectedSignature); const _act = Buffer.from(String(manifest.rfc3161Token.signature || ''));
  if (_exp.length === _act.length && crypto.timingSafeEqual(_exp, _act)) {
    console.log('[+] HMAC time-stamp token signature verified.');
  } else {
    console.error('[-] HMAC time-stamp token SIGNATURE MISMATCH!');
    allValid = false;
  }
}

if (allValid) {
  console.log('\\n[✔ SUCCESS] All evidence items verified with 100% cryptographic integrity.');
  process.exit(0);
} else {
  console.error('\\n[✖ FAILED] Forensic evidence package integrity verification FAILED.');
  process.exit(1);
}
`;

  return { bashScript, nodeScript };
}

/**
 * Export a forensic evidence bundle with an HMAC time-stamp token
 * (self-signed; NOT court-admissible RFC 3161 timestamping — see the file
 * header). The chain-of-custody hardwareUUID is derived from the evidence
 * content hash (R46).
 * @param {Object} caseMetadata
 * @param {Array<Object>} evidenceItems Array of { filename, content|buffer|path, type }
 * @param {Object} [options={}]
 * @returns {Promise<Object>} Evidence bundle export details
 */
export async function createEvidenceBundle(caseMetadata = {}, evidenceItems = [], options = {}) {
  const baseDir = options.outputDir || path.join(getVigilanteEvidenceDir(), 'bundles');
  await fs.mkdir(baseDir, { recursive: true });

  const timestamp = Date.now();
  const caseNumber = caseMetadata.caseNumber || `CASE-${new Date().getFullYear()}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
  const bundleId = `evidence-bundle-${caseNumber.toLowerCase()}-${timestamp}`;
  const bundleDir = path.join(baseDir, bundleId);
  await fs.mkdir(bundleDir, { recursive: true });

  // 1. Write evidence items and record their SHA-256 hashes
  const packagedItems = [];
  const seenFilenames = new Set();

  for (const item of evidenceItems) {
    const filename = path.basename(item.filename || 'evidence.dat');
    // Items are stored flat in the bundle: two items with the same basename
    // would silently overwrite each other and destroy evidence.
    if (seenFilenames.has(filename)) {
      throw new Error(`Duplicate evidence filename '${filename}': bundle items must have unique file names`);
    }
    seenFilenames.add(filename);
    const destPath = path.join(bundleDir, filename);

    let fileBuffer;
    if (item.content) {
      fileBuffer = Buffer.isBuffer(item.content) ? item.content : Buffer.from(item.content, 'utf8');
      await fs.writeFile(destPath, fileBuffer, { mode: 0o600 });
    } else if (item.path && fsSync.existsSync(item.path)) {
      fileBuffer = await fs.readFile(item.path);
      await fs.writeFile(destPath, fileBuffer, { mode: 0o600 });
    } else {
      fileBuffer = Buffer.from(JSON.stringify(item.data || {}), 'utf8');
      await fs.writeFile(destPath, fileBuffer, { mode: 0o600 });
    }

    const sha256 = crypto.createHash('sha256').update(fileBuffer).digest('hex');
    packagedItems.push({
      filename,
      type: item.type || 'RAW_EVIDENCE',
      size: fileBuffer.length,
      sha256,
      acquiredAt: new Date().toISOString()
    });
  }

  // 2. Generate aggregate items hash for the time-stamp token imprint
  const itemsPayload = packagedItems.map(i => i.sha256).sort().join('');
  const aggregateHash = crypto.createHash('sha256').update(itemsPayload).digest('hex');

  // 3. Generate HMAC time-stamp token (self-signed; not RFC 3161)
  const rfc3161Token = generateRfc3161Timestamp(aggregateHash, options);

  // 4. Generate ISO/IEC 27037 Chain of Custody Record, binding the
  // hardwareUUID to the evidence content hash (R46)
  const chainOfCustody = generateChainOfCustodyRecord({ ...caseMetadata, caseNumber, evidenceHash: aggregateHash });

  // 5. Assemble Evidence Manifest
  const manifest = {
    bundleId,
    caseNumber,
    exportedAt: new Date().toISOString(),
    standard: 'ISO/IEC 27037:2012 / HMAC time-stamp (self-signed, not RFC 3161)',
    evidenceItems: packagedItems,
    aggregateHash,
    rfc3161Token,
    chainOfCustody
  };

  const manifestPath = path.join(bundleDir, 'evidence_manifest.json');
  await fs.writeFile(manifestPath, JSON.stringify(manifest, null, 2), { mode: 0o600, encoding: 'utf8' });

  // 6. Generate standalone offline verification scripts
  const { bashScript, nodeScript } = generateVerificationScripts('evidence_manifest.json');
  const verifyBashPath = path.join(bundleDir, 'verify_bundle.sh');
  const verifyNodePath = path.join(bundleDir, 'verify_bundle.js');
  await fs.writeFile(verifyBashPath, bashScript, { mode: 0o755 });
  await fs.writeFile(verifyNodePath, nodeScript, { mode: 0o755 });

  logger.info('EVIDENCEPACK', `Created HMAC time-stamped evidence bundle [${bundleId}] (self-signed; not RFC 3161 / court-admissible).`);

  return {
    bundleId,
    bundleDir,
    caseNumber,
    manifestPath,
    itemCount: packagedItems.length,
    aggregateHash,
    rfc3161Token,
    verifyBashPath,
    verifyNodePath
  };
}

/**
 * Verify an existing HMAC time-stamped evidence bundle (self-signed; not
 * RFC 3161 / court-admissible)
 * @param {string} bundleDir Path to the evidence bundle directory
 * @returns {Promise<Object>} Verification result
 */
export async function verifyEvidenceBundle(bundleDir, options = {}) {
  const manifestPath = path.join(bundleDir, 'evidence_manifest.json');
  if (!fsSync.existsSync(manifestPath)) {
    return { valid: false, issue: 'Missing evidence_manifest.json' };
  }

  const manifest = JSON.parse(await fs.readFile(manifestPath, 'utf8'));
  const failures = [];

  for (const item of manifest.evidenceItems) {
    const itemPath = path.join(bundleDir, item.filename);
    if (!fsSync.existsSync(itemPath)) {
      failures.push(`Missing file: ${item.filename}`);
      continue;
    }
    const buf = await fs.readFile(itemPath);
    const calculatedHash = crypto.createHash('sha256').update(buf).digest('hex');
    if (calculatedHash.toLowerCase() !== item.sha256.toLowerCase()) {
      failures.push(`Hash mismatch on ${item.filename}: expected ${item.sha256}, got ${calculatedHash}`);
    }
  }

  const itemsPayload = manifest.evidenceItems.map(i => i.sha256).sort().join('');
  const calculatedAggregate = crypto.createHash('sha256').update(itemsPayload).digest('hex');

  const imprintMatches = manifest.rfc3161Token.tstInfo.messageImprint.hashedMessage === calculatedAggregate;
  if (!imprintMatches) {
    failures.push('HMAC time-stamp token message imprint does not match calculated aggregate evidence hash');
  }

  // Verify the time-stamp token's HMAC signature. The imprint check alone
  // is self-consistent: anyone can rewrite the files, the manifest hashes,
  // and the imprint together. Only the keyed signature binds the bundle to
  // the TSA key holder, so an unverifiable token fails verification.
  if (!manifest.rfc3161Token || !manifest.rfc3161Token.tstInfo || !manifest.rfc3161Token.signature) {
    failures.push('HMAC time-stamp token is missing or incomplete');
  } else {
    const tsaKey = resolveTsaKey(options.signingKey);
    if (!tsaKey) {
      failures.push('TSA key not configured: HMAC time-stamp token signature cannot be verified (set VIGILANTE_TSA_KEY or evidencepack.tsaKey in config.yaml)');
    } else {
      const expectedSignature = crypto.createHmac('sha256', tsaKey)
        .update(JSON.stringify(manifest.rfc3161Token.tstInfo))
        .digest('hex');
      const expectedBuf = Buffer.from(expectedSignature);
      const actualBuf = Buffer.from(manifest.rfc3161Token.signature);
      if (expectedBuf.length !== actualBuf.length || !crypto.timingSafeEqual(expectedBuf, actualBuf)) {
        failures.push('HMAC time-stamp token signature verification failed');
      }
    }
  }

  const isValid = failures.length === 0;

  return {
    valid: isValid,
    bundleId: manifest.bundleId,
    caseNumber: manifest.caseNumber,
    totalItems: manifest.evidenceItems.length,
    failures,
    rfc3161Timestamp: manifest.rfc3161Token.tstInfo.genTime
  };
}
