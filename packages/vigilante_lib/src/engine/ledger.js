/**
 * VIGILANTE Cryptographic Merkle Ledger & Legal Chain-of-Custody Engine
 * Provides immutable append-only hash chaining, Merkle tree root calculation,
 * cryptographic inclusion proofs, tamper detection, and legal evidence verification.
 *
 * Entry hash versions (A-3 migration):
 * - v1 (legacy, pre-sweep-4): canonical hash covered signer.id only, so
 *   signer.role / signer.keyId could be rewritten post-hoc without breaking
 *   the entry hash or signature. Entries written before the migration have
 *   no `hashVersion` field.
 * - v2 (current): new entries carry `hashVersion: 2` and the canonical hash
 *   also covers signer.role and signer.keyId, binding the claimed role to
 *   the signature.
 * Verification recomputes each entry with the algorithm its `hashVersion`
 * selects. Stripping/adding the field switches the algorithm and therefore
 * breaks the stored entryHash, so the version cannot be forged either way.
 * Legacy (v1) entries still verify — a pre-existing ledger is not bricked —
 * but they are reported explicitly (`legacyEntries` / `legacyEntryCount`)
 * because their signer role/keyId are NOT hash-bound and must not be
 * presented as certified. Mixed v1+v2 chains verify entry-by-entry.
 */

import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { logger } from '../utils/logger.js';
import { requireLedgerSigningSecret, resolveLedgerSigningSecret } from './config.js';

export const GENESIS_PREV_HASH = '0000000000000000000000000000000000000000000000000000000000000000';
export const LEDGER_HASH_VERSION = 2;
const DEFAULT_LEDGER_DIR = path.resolve(process.cwd(), '.vigilante/ledger');

/**
 * Deterministic SHA-256 hash helper
 * @param {string|Buffer|Object} data
 * @returns {string} Hex-encoded SHA-256
 */
export function hashData(data) {
  const buf = typeof data === 'string'
    ? Buffer.from(data, 'utf8')
    : Buffer.isBuffer(data)
      ? data
      : Buffer.from(JSON.stringify(data), 'utf8');
  return crypto.createHash('sha256').update(buf).digest('hex');
}

/**
 * True for entries written before hash v2 (no hashVersion field, or an
 * explicit 1). Their signer role/keyId are not covered by the entry hash.
 */
export function isLegacyLedgerEntry(entry) {
  return !entry || entry.hashVersion === undefined || entry.hashVersion === null || entry.hashVersion === 1;
}

/**
 * Compute deterministic hash for a ledger entry structure.
 * v2 entries (hashVersion >= 2) bind signer id + role + keyId; legacy
 * entries recompute with the original v1 canonical form so pre-existing
 * ledgers keep verifying (flagged as legacy by verifyLedgerIntegrity).
 * @param {Object} entry
 * @returns {string}
 */
export function calculateEntryHash(entry) {
  if (!isLegacyLedgerEntry(entry)) {
    return hashData({
      hashVersion: entry.hashVersion,
      index: entry.index,
      timestamp: entry.timestamp,
      entryType: entry.entryType,
      payloadHash: hashData(entry.payload),
      prevHash: entry.prevHash,
      signerId: entry.signer?.id || 'anonymous',
      signerRole: entry.signer?.role || 'unknown',
      signerKeyId: entry.signer?.keyId || 'unknown'
    });
  }
  const canonicalData = {
    index: entry.index,
    timestamp: entry.timestamp,
    entryType: entry.entryType,
    payloadHash: hashData(entry.payload),
    prevHash: entry.prevHash,
    signerId: entry.signer?.id || 'anonymous'
  };
  return hashData(canonicalData);
}

// A-13: appends are read-all -> index=length -> append. Without
// serialization two concurrent appends compute the same index/prevHash and
// fork the chain permanently. A per-directory promise chain (same pattern
// as instances.js) serializes appends/init in this process; entries evict
// once settled so the map does not grow per ledger ever touched.
const ledgerWriteChains = new Map();

// Diagnostic for tests: chains currently held (must drain to 0).
export function getLedgerWriteChainCount() {
  return ledgerWriteChains.size;
}

function withLedgerWriteLock(ledgerDir, fn) {
  const key = path.resolve(ledgerDir);
  const prev = ledgerWriteChains.get(key) || Promise.resolve();
  const run = prev.then(fn, fn);
  const settled = run.catch(() => {});
  ledgerWriteChains.set(key, settled);
  settled.then(() => {
    if (ledgerWriteChains.get(key) === settled) ledgerWriteChains.delete(key);
  });
  return run;
}

/**
 * Read and parse the ledger file without bricking on a torn final line
 * (A-13: a crash mid-append leaves a partial last line; the old code threw
 * on JSON.parse and bricked both append and verify forever).
 *
 * Returns { exists, entries, tornTail, tornBytes, corruptLine }:
 * - exists=false: no ledger.jsonl at all (distinguishable from empty).
 * - tornTail=true: the final non-empty line is unparseable. It is dropped
 *   from `entries` and flagged explicitly; it was never a complete entry.
 * - corruptLine=<index>: an unparseable line that is NOT the final line.
 *   That is corruption/tampering, not a torn write — callers fail closed.
 */
async function readLedger(ledgerDir) {
  const ledgerFile = path.join(ledgerDir, 'ledger.jsonl');
  let content;
  try {
    content = await fs.readFile(ledgerFile, 'utf8');
  } catch (err) {
    if (err.code === 'ENOENT') {
      return { exists: false, entries: [], tornTail: false, tornBytes: 0, corruptLine: null, content: '' };
    }
    throw err;
  }

  const lines = content.split('\n');
  // Index of the last line carrying any content; anything after it is the
  // trailing newline of a well-formed file.
  let lastContentIdx = -1;
  for (let i = lines.length - 1; i >= 0; i--) {
    if (lines[i].trim() !== '') { lastContentIdx = i; break; }
  }

  const entries = [];
  let tornTail = false;
  let tornBytes = 0;
  let corruptLine = null;

  for (let i = 0; i <= lastContentIdx; i++) {
    const line = lines[i];
    if (line.trim() === '') continue;
    try {
      entries.push(JSON.parse(line));
    } catch {
      if (i === lastContentIdx) {
        tornTail = true;
        tornBytes = Buffer.byteLength(line, 'utf8');
      } else {
        corruptLine = entries.length;
        break;
      }
    }
  }

  return { exists: true, entries, tornTail, tornBytes, corruptLine, content };
}

/**
 * Initialize append-only audit ledger
 * @param {string} ledgerDir
 * @param {Object} options
 * @returns {Promise<Object>}
 */
export async function initAuditLedger(ledgerDir = DEFAULT_LEDGER_DIR, options = {}) {
  return withLedgerWriteLock(ledgerDir, async () => {
    await fs.mkdir(ledgerDir, { recursive: true });
    const ledgerFile = path.join(ledgerDir, 'ledger.jsonl');
    const metaFile = path.join(ledgerDir, 'metadata.json');

    const { exists, entries, tornTail, corruptLine } = await readLedger(ledgerDir);
    if (!exists) {
      await fs.writeFile(ledgerFile, '', 'utf8');
    }
    if (tornTail) {
      logger.warn(`Ledger initialization: torn final line in ${ledgerFile} (crash mid-append?); it is not a complete entry and will be truncated on next append.`);
    }
    if (corruptLine !== null) {
      logger.warn(`Ledger initialization: unparseable non-final line at entry position ${corruptLine} in ${ledgerFile}; verification will fail closed.`);
    }

    const metadata = {
      initializedAt: new Date().toISOString(),
      ledgerDir,
      ledgerFile,
      entryCount: entries.length,
      lastHash: entries.length > 0 ? (entries[entries.length - 1].entryHash || GENESIS_PREV_HASH) : GENESIS_PREV_HASH,
      genesisHash: GENESIS_PREV_HASH,
      cipherSuite: 'SHA256-HMAC-MERKLE-V2',
      hashVersion: LEDGER_HASH_VERSION,
      tornTail,
      corruptLine
    };

    if (!fsSync.existsSync(metaFile)) {
      await fs.writeFile(metaFile, JSON.stringify(metadata, null, 2), 'utf8');
    }

    return metadata;
  });
}

/**
 * Read all complete entries from ledger directory. A torn final line is
 * dropped (see readLedger); use verifyLedgerIntegrity to surface it.
 * Unparseable non-final lines throw — that is corruption, not a torn write.
 * @param {string} ledgerDir
 * @returns {Promise<Array<Object>>}
 */
export async function getLedgerEntries(ledgerDir = DEFAULT_LEDGER_DIR) {
  const { entries, corruptLine } = await readLedger(ledgerDir);
  if (corruptLine !== null) {
    throw new Error(`Ledger corruption: unparseable line at entry position ${corruptLine} in ${path.join(ledgerDir, 'ledger.jsonl')} (not the final line, so not a torn append)`);
  }
  return entries;
}

/**
 * Append an immutable entry to the ledger. Serialized per ledger directory
 * (A-13). A torn final line left by a crashed append is truncated before
 * appending (it was never a complete entry) and reported on the returned
 * object as `recoveredTornTail: true` — that flag is not persisted.
 * @param {string} entryType - e.g. 'INCIDENT_VERDICT', 'CONTAINMENT_ACTION', 'FORENSIC_CAPTURE'
 * @param {Object|string} payload - Evidence, alert, or action record
 * @param {Object} signerInfo - Signer identity and role
 * @param {Object} options - { ledgerDir, signingSecret }
 * @returns {Promise<Object>} The signed and chained entry
 */
export async function appendLedgerEntry(entryType, payload, signerInfo = {}, options = {}) {
  const ledgerDir = options.ledgerDir || DEFAULT_LEDGER_DIR;
  return withLedgerWriteLock(ledgerDir, async () => {
    await fs.mkdir(ledgerDir, { recursive: true });
    const ledgerFile = path.join(ledgerDir, 'ledger.jsonl');

    const { exists, entries: existingEntries, tornTail, corruptLine, content } = await readLedger(ledgerDir);
    if (corruptLine !== null) {
      // Fail closed: appending onto a corrupt chain would fork/launder it.
      throw new Error(`Refusing to append: ledger corruption at entry position ${corruptLine} in ${ledgerFile} (unparseable non-final line)`);
    }

    let recoveredTornTail = false;
    if (tornTail) {
      // Truncate back to the end of the last complete line. The torn bytes
      // are an incomplete JSON fragment, never a signed entry.
      // Keep only up to the newline preceding the torn line. If there is
      // none, the whole file was one torn line.
      const lines = content.split('\n');
      let lastContentIdx = -1;
      for (let i = lines.length - 1; i >= 0; i--) {
        if (lines[i].trim() !== '') { lastContentIdx = i; break; }
      }
      const keepText = lastContentIdx > 0 ? lines.slice(0, lastContentIdx).join('\n') + '\n' : '';
      await fs.writeFile(ledgerFile, keepText, 'utf8');
      recoveredTornTail = true;
      logger.warn(`Ledger append: truncated torn final line in ${ledgerFile} before appending (recovered from crash mid-append).`);
    }

    const index = existingEntries.length;
    const prevHash = index === 0 ? GENESIS_PREV_HASH : existingEntries[index - 1].entryHash;

    const signer = {
      id: signerInfo.id || 'agent:vigilante-soar',
      role: signerInfo.role || 'IncidentCommander',
      keyId: signerInfo.keyId || 'secp256k1-local'
    };

    const draftEntry = {
      index,
      timestamp: new Date().toISOString(),
      entryType: String(entryType || 'GENERIC_AUDIT'),
      payload,
      signer,
      prevHash,
      hashVersion: LEDGER_HASH_VERSION
    };

    const entryHash = calculateEntryHash(draftEntry);
    // Fail closed: an entry signed with a source-shipped default secret is
    // forgeable by anyone, so refuse to append without a provisioned key.
    const secret = requireLedgerSigningSecret(options.signingSecret);
    const signature = crypto.createHmac('sha256', secret).update(entryHash).digest('hex');

    const finalEntry = {
      ...draftEntry,
      entryHash,
      signature
    };

    // If the previous complete line has no trailing newline (hand-edited
    // or externally written file), do not glue the new entry onto it.
    const needsNewline = exists && !recoveredTornTail && content.length > 0 && !content.endsWith('\n');
    await fs.appendFile(ledgerFile, (needsNewline ? '\n' : '') + JSON.stringify(finalEntry) + '\n', 'utf8');
    return recoveredTornTail ? { ...finalEntry, recoveredTornTail: true } : finalEntry;
  });
}

/**
 * Build balanced binary Merkle tree and calculate Merkle root
 * @param {Array<Object|string>} entries - List of entries or hashes
 * @returns {{ root: string|null, leafCount: number, treeLevels: Array<Array<string>> }}
 */
export function buildMerkleRoot(entries = []) {
  if (!entries || entries.length === 0) {
    return { root: null, leafCount: 0, treeLevels: [] };
  }

  // Extract leaf hashes
  let currentLevel = entries.map(e => {
    if (typeof e === 'string') return e;
    return e.entryHash || hashData(e);
  });

  const treeLevels = [currentLevel.slice()];

  while (currentLevel.length > 1) {
    const nextLevel = [];
    for (let i = 0; i < currentLevel.length; i += 2) {
      const left = currentLevel[i];
      const right = i + 1 < currentLevel.length ? currentLevel[i + 1] : left; // duplicate if odd
      const parent = hashData(left + right);
      nextLevel.push(parent);
    }
    treeLevels.push(nextLevel);
    currentLevel = nextLevel;
  }

  return {
    root: currentLevel[0] || null,
    leafCount: entries.length,
    treeLevels
  };
}

/**
 * Generate cryptographic Merkle inclusion audit proof for an entry index
 * @param {number} entryIndex
 * @param {Array<Object|string>} entries
 * @returns {{ entryIndex: number, entryHash: string, proof: Array<Object>, root: string }}
 */
export function generateInclusionProof(entryIndex, entries = []) {
  if (entryIndex < 0 || entryIndex >= entries.length) {
    throw new Error(`Invalid entryIndex: ${entryIndex}, entries length: ${entries.length}`);
  }

  const { root, treeLevels } = buildMerkleRoot(entries);
  const targetEntry = entries[entryIndex];
  const targetHash = typeof targetEntry === 'string' ? targetEntry : (targetEntry.entryHash || hashData(targetEntry));

  const proof = [];
  let idx = entryIndex;

  // Traverse tree levels from leaves up to root - 1
  for (let level = 0; level < treeLevels.length - 1; level++) {
    const nodes = treeLevels[level];
    const isRightNode = idx % 2 === 1;
    const siblingIdx = isRightNode ? idx - 1 : (idx + 1 < nodes.length ? idx + 1 : idx);

    proof.push({
      position: isRightNode ? 'left' : 'right',
      hash: nodes[siblingIdx]
    });

    idx = Math.floor(idx / 2);
  }

  return {
    entryIndex,
    entryHash: targetHash,
    proof,
    root
  };
}

/**
 * Verify cryptographic inclusion proof against a known Merkle root
 * @param {string} entryHash
 * @param {Array<{ position: 'left'|'right', hash: string }>} proof
 * @param {string} merkleRoot
 * @returns {boolean}
 */
export function verifyInclusionProof(entryHash, proof = [], merkleRoot) {
  if (!entryHash || !merkleRoot) return false;
  if (proof.length === 0) {
    return entryHash === merkleRoot;
  }

  let currentHash = entryHash;
  for (const step of proof) {
    if (step.position === 'right') {
      currentHash = hashData(currentHash + step.hash);
    } else {
      currentHash = hashData(step.hash + currentHash);
    }
  }

  return currentHash === merkleRoot;
}

/**
 * Traverse the entire ledger chain and verify cryptographic integrity.
 *
 * A-3: an absent or empty ledger is NOT "valid" — a deleted ledger was
 * previously indistinguishable from a pristine one. Result always carries
 * the back-compatible { valid, count, merkleRoot, lastHash } fields plus:
 * - status: 'valid' | 'invalid' | 'no_ledger' | 'empty' | 'torn_tail' |
 *   'corrupt' | 'unconfigured'
 * - legacyEntries / legacyEntryCount: indices of v1 entries whose signer
 *   role/keyId are not hash-bound (they verify, but are flagged).
 * - tornTail: a partial final line was present (A-13). The complete
 *   entries may verify, but `valid` is false until the torn tail is
 *   recovered by an append, because a lost/truncated write cannot be
 *   distinguished from tampering.
 * @param {string} ledgerDir
 * @param {Object} options
 * @returns {Promise<Object>}
 */
export async function verifyLedgerIntegrity(ledgerDir = DEFAULT_LEDGER_DIR, options = {}) {
  const { exists, entries, tornTail, corruptLine } = await readLedger(ledgerDir);
  const legacyEntries = entries
    .map((entry, i) => (isLegacyLedgerEntry(entry) ? i : -1))
    .filter(i => i >= 0);
  const base = {
    count: entries.length,
    merkleRoot: entries.length > 0 ? buildMerkleRoot(entries).root : null,
    lastHash: entries.length > 0 ? entries[entries.length - 1].entryHash : GENESIS_PREV_HASH,
    legacyEntries,
    legacyEntryCount: legacyEntries.length,
    tornTail
  };

  if (!exists) {
    return {
      ...base,
      valid: false,
      status: 'no_ledger',
      issue: `No ledger found at ${path.join(ledgerDir, 'ledger.jsonl')}: nothing to verify (a missing/deleted ledger is not a valid ledger)`
    };
  }
  if (corruptLine !== null) {
    return {
      ...base,
      valid: false,
      status: 'corrupt',
      corruptedIndex: corruptLine,
      issue: `Ledger corruption: unparseable line at entry position ${corruptLine} (not the final line, so not a torn append)`
    };
  }
  if (entries.length === 0 && !tornTail) {
    return {
      ...base,
      valid: false,
      status: 'empty',
      issue: 'Ledger file exists but contains no entries: nothing has been recorded or verified'
    };
  }

  const secret = resolveLedgerSigningSecret(options.signingSecret);
  if (!secret) {
    return {
      ...base,
      valid: false,
      status: 'unconfigured',
      merkleRoot: null,
      issue: 'Ledger signing secret is not configured: entry signatures cannot be verified (set VIGILANTE_LEDGER_SECRET or ledger.signingSecret in config.yaml)'
    };
  }

  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];

    // Check index sequencing
    if (entry.index !== i) {
      return {
        ...base,
        valid: false,
        status: 'invalid',
        corruptedIndex: i,
        issue: `Sequence gap: expected index ${i}, found ${entry.index}`
      };
    }

    // Check prevHash chain
    const expectedPrevHash = i === 0 ? GENESIS_PREV_HASH : entries[i - 1].entryHash;
    if (entry.prevHash !== expectedPrevHash) {
      return {
        ...base,
        valid: false,
        status: 'invalid',
        corruptedIndex: i,
        issue: `Broken hash chain at index ${i}: prevHash mismatch`
      };
    }

    // Verify recalculation of entryHash (algorithm selected by hashVersion;
    // v2 binds signer role/keyId, legacy v1 does not — see header).
    const recalculatedHash = calculateEntryHash(entry);
    if (entry.entryHash !== recalculatedHash) {
      return {
        ...base,
        valid: false,
        status: 'invalid',
        corruptedIndex: i,
        issue: `Tampered entry content at index ${i}: entryHash mismatch`
      };
    }

    // Verify signature
    const expectedSig = crypto.createHmac('sha256', secret).update(entry.entryHash).digest('hex');
    if (entry.signature !== expectedSig) {
      return {
        ...base,
        valid: false,
        status: 'invalid',
        corruptedIndex: i,
        issue: `Invalid cryptographic signature at index ${i}`
      };
    }
  }

  if (tornTail) {
    return {
      ...base,
      valid: false,
      status: 'torn_tail',
      issue: `Torn final line after ${entries.length} complete entr${entries.length === 1 ? 'y' : 'ies'}: a partial write (crash mid-append) or truncation is present. Complete entries verify, but the ledger is not certified until the torn tail is recovered.`
    };
  }

  return {
    ...base,
    valid: true,
    status: 'valid'
  };
}

function markdownCell(value) {
  return String(value ?? 'unknown').replace(/[|\r\n]+/g, ' ').trim() || 'unknown';
}

/**
 * Generate a Legal Chain-of-Custody Report for an incident.
 *
 * A-3: the export verifies the whole ledger FIRST and only certifies when
 * verification passes and at least one entry actually matches the incident.
 * Previously it fell back to ALL entries on no-match and asserted an
 * affidavit over unverified (possibly tampered / unrelated / role-escalated)
 * records. Now:
 * - verification failure / missing / empty / torn ledger: returns an
 *   explicitly NOT-CERTIFIED report (certified:false) naming the failure;
 *   no affidavit language.
 * - no matching entries: empty report (entries:[], merkleRoot:null),
 *   never the whole ledger.
 * - matching legacy (v1) entries: listed, but not certified, because their
 *   signer role/keyId are not hash-bound.
 * Back-compatible fields { incidentId, markdown, entries, merkleRoot } are
 * kept; `verification`, `certified`, and `certificationNote` are added.
 * @param {string} incidentId
 * @param {string} ledgerDir
 * @param {Object} [options] - { signingSecret }
 * @returns {Promise<Object>}
 */
export async function exportLegalChainOfCustody(incidentId, ledgerDir = DEFAULT_LEDGER_DIR, options = {}) {
  if (!incidentId || typeof incidentId !== 'string' || incidentId.trim() === '') {
    throw new Error('exportLegalChainOfCustody requires a non-empty incidentId');
  }

  const verification = await verifyLedgerIntegrity(ledgerDir, options);
  const { entries, corruptLine } = await readLedger(ledgerDir);
  const relevant = corruptLine !== null ? [] : entries.filter(e => {
    if (!e.payload) return false;
    if (typeof e.payload === 'string') return e.payload.includes(incidentId);
    return e.payload.incidentId === incidentId || JSON.stringify(e.payload).includes(incidentId);
  });
  const relevantLegacy = relevant.filter(e => isLegacyLedgerEntry(e)).map(e => e.index);

  const header = [
    `# ⚖️ LEGAL CHAIN-OF-CUSTODY AUDIT REPORT`,
    `**Incident Reference:** \`${markdownCell(incidentId)}\``,
    `**Generated:** ${new Date().toISOString()}`,
    `**Ledger Verification:** ${verification.valid ? '✔ VALID' : `✖ NOT VALID (${verification.status})`}`,
    `**Ledger Entries Verified:** ${verification.count}`,
    `**Matching Evidence Entries:** ${relevant.length}`
  ];

  const entryTable = relevant.length > 0 ? [
    ``,
    `| Index | Timestamp (UTC) | Type | Signer | Hash Checkpoint |`,
    `| :--- | :--- | :--- | :--- | :--- |`,
    ...relevant.map(e => `| \`#${e.index}\` | ${markdownCell(e.timestamp)} | \`${markdownCell(e.entryType)}\` | ${markdownCell(e.signer?.role)} (${markdownCell(e.signer?.id)})${isLegacyLedgerEntry(e) ? ' ⚠️ legacy hash: role/keyId not hash-bound' : ''} | \`${String(e.entryHash || '').slice(0, 16)}...\` |`)
  ] : [];

  // Refuse to certify anything that did not verify, matched nothing, or
  // rests on legacy entries whose signer role is not hash-bound.
  let certificationNote = null;
  if (!verification.valid) {
    certificationNote = `Ledger verification failed (${verification.status}): ${verification.issue || 'unknown issue'}`;
  } else if (relevant.length === 0) {
    certificationNote = `No ledger entries match incident '${incidentId}'; there is nothing to certify.`;
  } else if (relevantLegacy.length > 0) {
    certificationNote = `Matching entr${relevantLegacy.length === 1 ? 'y' : 'ies'} #${relevantLegacy.join(', #')} use the legacy v1 hash, which does not bind signer role/keyId; the claimed signer role cannot be certified.`;
  }

  if (certificationNote) {
    const markdown = [
      ...header,
      ``,
      `## ⛔ NOT CERTIFIED`,
      `This report is **not** a certified chain-of-custody affidavit. ${certificationNote}`,
      `No assertion is made that records are unaltered, complete, or attributable to the claimed signer roles.`,
      ...entryTable,
      ``,
      `---\n*Generated by VIGILANTE Autonomous Security Operating Center — uncertified export*`
    ].join('\n');
    return {
      incidentId,
      markdown,
      entries: relevant,
      merkleRoot: relevant.length > 0 ? buildMerkleRoot(relevant).root : null,
      ledgerMerkleRoot: verification.merkleRoot,
      verification,
      certified: false,
      certificationNote
    };
  }

  const { root } = buildMerkleRoot(relevant);
  const markdown = [
    `# ⚖️ LEGAL CHAIN-OF-CUSTODY AUDIT AFFIDAVIT`,
    `**Incident Reference:** \`${markdownCell(incidentId)}\``,
    `**Generated:** ${new Date().toISOString()}`,
    `**Cryptographic Merkle Root (matching entries):** \`${root}\``,
    `**Ledger Merkle Root (all ${verification.count} entries):** \`${verification.merkleRoot}\``,
    `**Total Evidence Entries:** ${relevant.length}`,
    ``,
    `## Cryptographic Verification Statement`,
    `The full ledger (${verification.count} entries) was verified before this export: sequence, hash chain, entry hashes (hash v${LEDGER_HASH_VERSION}, binding signer id, role, and key id), and HMAC signatures all check out. The ${relevant.length} record(s) below match this incident and are recorded in that append-only, SHA-256 hash-chained cryptographic ledger.`,
    ...entryTable,
    ``,
    `## Merkle Proof Verification`,
    `Each individual evidence entry can be independently verified against Merkle Root \`${root}\` without disclosing unredacted sibling metadata.`,
    ``,
    `---\n*Certified by VIGILANTE Autonomous Security Operating Center*`
  ].join('\n');

  return {
    incidentId,
    markdown,
    entries: relevant,
    merkleRoot: root,
    ledgerMerkleRoot: verification.merkleRoot,
    verification,
    certified: true,
    certificationNote: null
  };
}
