import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import { logger } from '../utils/logger.js';
import { signFile } from './gpg.js';
import {
  loadConfig,
  getVigilanteConfigDir,
  sanitizePathComponent,
  resolvePathInside,
  writePrivateFile
} from './config.js';

// A JSON string literal is also a valid Python string literal for the
// values scaffolded here, and it neutralizes quotes/newlines/backslashes
// that would otherwise break out of the generated solve.py/exploit.py.
function pyString(value) {
  return JSON.stringify(String(value ?? ''));
}

// Collapse a value to a single inert line for Python comments and
// Markdown headings, where a newline would start a new statement/section.
function singleLine(value) {
  return String(value ?? '').replace(/[\u0000-\u001f\u007f]+/g, ' ').trim();
}

function validPort(value, fallback) {
  if (value === undefined || value === null || value === '') return fallback;
  const port = Number(value);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid challenge port '${value}': expected an integer in 1-65535`);
  }
  return port;
}

/**
 * Initializes and scaffolds a structured local CTF participant workspace
 */
export async function initCtfWorkspace({
  targetDir = './ctf-workspace',
  tournamentTitle = 'Vigilante CTF Tournament',
  tournamentUrl = 'https://ctf.vigilante.local',
  teamToken = null,
  teamName = 'Team Unknown',
  challenges = []
} = {}) {
  const absTargetDir = path.resolve(targetDir);
  await fs.mkdir(absTargetDir, { recursive: true });

  const categories = ['web', 'pwn', 'crypto', 'rev', 'forensics', 'misc'];
  for (const cat of categories) {
    await fs.mkdir(path.join(absTargetDir, cat), { recursive: true });
  }

  // Create writeups directory
  await fs.mkdir(path.join(absTargetDir, 'writeups'), { recursive: true });

  // Save workspace configuration. The team token is deliberately NOT
  // persisted: nothing reads it back (no resume path consumes
  // .vigilante-ctf.json), so storing it would only leave a live
  // credential in the workspace. Callers re-supply it per session
  // (CLI: $VIGILANTE_CTF_TEAM_TOKEN / stdin). The config file is still
  // written 0600 as defense in depth.
  void teamToken;
  const configData = {
    tournamentTitle,
    tournamentUrl,
    teamName,
    teamTokenStored: false,
    initializedAt: new Date().toISOString(),
    challengesCount: challenges.length
  };

  await writePrivateFile(
    path.join(absTargetDir, '.vigilante-ctf.json'),
    JSON.stringify(configData, null, 2),
    'utf8'
  );

  // Scaffold challenge directories
  const scaffolded = [];
  for (const chal of challenges) {
    const cat = sanitizePathComponent(String(chal.category || 'misc').toLowerCase());
    const safeId = sanitizePathComponent(chal.id || chal.name);
    const chalDir = resolvePathInside(absTargetDir, cat, safeId);
    await fs.mkdir(chalDir, { recursive: true });

    const safeName = singleLine(chal.name || chal.id || safeId);
    const connection = chal.connectionString
      ? singleLine(chal.connectionString).replace(/`/g, "'")
      : (cat === 'web'
        ? `http://ctf.vigilante.local:${validPort(chal.port, 8080)}`
        : `nc ctf.vigilante.local ${validPort(chal.port, 31337)}`);

    // Generate challenge README.md
    const readmeContent = `# ${safeName}
**Category**: ${singleLine(chal.category || 'misc').toUpperCase()}
**Difficulty**: ${singleLine(chal.difficulty || 'Normal')}
**Points**: ${Number.isFinite(Number(chal.currentPoints)) && chal.currentPoints ? Number(chal.currentPoints) : 500} pts
**Connection**: \`${connection}\`

---

## 📝 Challenge Description
${chal.description || 'No description provided.'}

## 💡 Hints
${(chal.hints && chal.hints.length > 0) ? chal.hints.map(h => `- ${h}`).join('\n') : '- No hints unlocked yet.'}

---

## 🚩 Flag Submission
To submit your flag using Vigilante CLI:
\`\`\`bash
$ vigilante ctf submit ${safeId} VIGILANTE{...}
\`\`\`
`;
    await fs.writeFile(path.join(chalDir, 'README.md'), readmeContent, 'utf8');

    // Generate boilerplate starter solve scripts
    if (cat === 'pwn') {
      const pwnTemplate = `#!/usr/bin/env python3
# Pwntools Exploit Template for ${safeName}
from pwn import *

context.arch = 'amd64'
context.terminal = ['tmux', 'splitw', '-h']

HOST = ${pyString(String(tournamentUrl).replace(/https?:\/\//, ''))}
PORT = ${validPort(chal.port, 31337)}

def start():
    if args.REMOTE:
        return remote(HOST, PORT)
    else:
        return process(${pyString(`./${safeId}.elf`)})

io = start()
# TODO: Inject buffer overflow or format string payload
# payload = cyclic(128)
# io.sendlineafter(b"Input: ", payload)

io.interactive()
`;
      await fs.writeFile(path.join(chalDir, 'solve.py'), pwnTemplate, 'utf8');
    } else if (cat === 'web') {
      const webTemplate = `#!/usr/bin/env python3
# Web Exploitation Script for ${safeName}
import requests

TARGET = ${pyString(`${tournamentUrl}:${validPort(chal.port, 8080)}`)}
session = requests.Session()

# Step 1: Probe target endpoint
res = session.get(TARGET)
print(f"[*] Status: {res.status_code}")
print(f"[*] Headers: {res.headers}")

# TODO: Inject authentication bypass or SQLi payload
`;
      await fs.writeFile(path.join(chalDir, 'exploit.py'), webTemplate, 'utf8');
    } else if (cat === 'crypto') {
      const cryptoTemplate = `#!/usr/bin/env python3
# Cryptographic Solver for ${safeName}
import socket

HOST = ${pyString(String(tournamentUrl).replace(/https?:\/\//, ''))}
PORT = ${validPort(chal.port, 20001)}

# Connect to oracle service
s = socket.socket()
s.connect((HOST, PORT))
banner = s.recv(1024)
print(banner.decode())

# TODO: Query oracle and compute decryption
`;
      await fs.writeFile(path.join(chalDir, 'solve.py'), cryptoTemplate, 'utf8');
    }

    scaffolded.push(chal.id);
  }

  logger.info('CTF_CLIENT:INIT', `Initialized workspace at ${absTargetDir} with ${scaffolded.length} challenges.`);
  return {
    workspacePath: absTargetDir,
    scaffoldedCount: scaffolded.length,
    categories,
    teamTokenPersisted: false
  };
}

/**
 * Submits a flag either to a local TournamentEngine or writes a local solve log
 */
export async function submitLocalFlag({
  challengeId,
  flag,
  tournamentEngine = null,
  teamId = null,
  workspaceDir = './ctf-workspace'
}) {
  if (!challengeId || !flag) {
    throw new Error('Both challengeId and flag are required for submission');
  }

  const cleanFlag = flag.trim();

  // If local engine is provided, execute validation
  if (tournamentEngine && teamId) {
    const result = tournamentEngine.submitFlag({
      teamId,
      challengeId,
      flag: cleanFlag
    });

    return result;
  }

  // No engine attached means nothing was validated. Report that honestly
  // instead of a fabricated success verdict.
  return {
    success: false,
    validated: false,
    message: `No tournament engine attached: flag for '${challengeId}' was NOT validated`
  };
}

/**
 * Generates an RFC 4880 GPG-signed writeup for competition prize verification
 */
export async function generateSignedWriteup({
  challengeId,
  challengeName = 'Challenge',
  category = 'web',
  author = 'Participant',
  teamName = 'Team',
  vulnerabilityDescription = '',
  exploitScript = '',
  flag = '',
  outputDir = './ctf-workspace/writeups'
}) {
  const absOutputDir = path.resolve(outputDir);
  await fs.mkdir(absOutputDir, { recursive: true });

  const safeChal = String(challengeId).toLowerCase().replace(/[^a-z0-9_-]/g, '-');
  const filename = `writeup-${safeChal}.md`;
  const filePath = resolvePathInside(absOutputDir, filename);

  const writeupMarkdown = `# 🚩 CTF Solution Writeup: ${singleLine(challengeName)}
**Challenge ID**: \`${singleLine(challengeId).replace(/`/g, "'")}\`
**Category**: ${singleLine(category).toUpperCase()}
**Author**: ${singleLine(author)} (${singleLine(teamName)})
**Timestamp**: ${new Date().toISOString()}
**Captured Flag**: \`${flag}\`

---

## 🔍 Vulnerability Analysis
${vulnerabilityDescription || 'Identified security flaw in input validation / boundary handling.'}

---

## 💥 Exploit Mechanics & Proof of Concept
\`\`\`python
${exploitScript || '# Working exploit script'}
\`\`\`

---

*Generated and cryptographically sealed via Vigilante CTF Operator.*
`;

  // Flag-bearing: owner-only regardless of umask.
  await writePrivateFile(filePath, writeupMarkdown, 'utf8');

  // Attempt GPG signature
  let signaturePath = null;
  let isSigned = false;
  const cfg = loadConfig();

  if (cfg.gpg?.enabled) {
    try {
      const sigRes = await signFile(filePath, { keyId: cfg.gpg.keyId });
      signaturePath = sigRes.signaturePath;
      isSigned = true;
    } catch (err) {
      logger.warn('CTF_CLIENT:WRITEUP:GPG', `Could not sign writeup: ${err.message}`);
    }
  }

  return {
    filePath,
    signaturePath,
    isSigned,
    filename
  };
}

// ==============================================================================
// Automated PoC Session Recorder & Merkle Evidence Sealer
// ==============================================================================

/**
 * Records an execution session to Asciinema v2 terminal cast (.cast) format
 */
export async function recordSolveSession({
  challengeId,
  command = 'python3 solve.py',
  output = '',
  inputData = '',
  durationMs = 1200,
  outputDir = './ctf-workspace/casts'
} = {}) {
  if (!challengeId) {
    throw new Error('challengeId required for session recording');
  }

  const absDir = path.resolve(outputDir);
  await fs.mkdir(absDir, { recursive: true });

  const safeChal = String(challengeId).toLowerCase().replace(/[^a-z0-9_-]/g, '-');
  const filename = `session-${safeChal}-${Date.now()}.cast`;
  const filePath = resolvePathInside(absDir, filename);

  // Honesty (A-26): this function reconstructs a cast from caller-supplied
  // text; it does not record a live terminal. Event offsets/duration are
  // therefore synthetic layout, and with no real output the whole cast is
  // synthetic. Both facts are marked in the header/title instead of
  // inventing a successful solve.
  const hasRealOutput = typeof output === 'string' && output.length > 0;
  const synthetic = !hasRealOutput;
  const safeDurationMs = Number.isFinite(Number(durationMs)) && Number(durationMs) >= 0
    ? Number(durationMs)
    : 1200;

  const header = JSON.stringify({
    version: 2,
    width: 120,
    height: 35,
    timestamp: Math.floor(Date.now() / 1000),
    title: synthetic
      ? `[SYNTHETIC - no recorded output] Vigilante CTF Solve Replay: ${singleLine(challengeId)}`
      : `Vigilante CTF Solve Replay: ${singleLine(challengeId)}`,
    synthetic,
    runner: synthetic ? 'none' : 'reconstructed-from-supplied-output',
    timestampsSynthetic: true,
    env: { SHELL: '/bin/bash', TERM: 'xterm-256color' }
  });

  const lines = [header];
  lines.push(JSON.stringify([0.1, 'o', `$ ${singleLine(command)}\r\n`]));
  if (inputData) {
    lines.push(JSON.stringify([0.3, 'i', `${inputData}\r\n`]));
  }
  const cleanOutput = hasRealOutput
    ? output.replace(/\r?\n/g, '\r\n')
    : '[synthetic placeholder: no session output was recorded]\r\n';
  lines.push(JSON.stringify([0.6, 'o', cleanOutput]));
  if (hasRealOutput) {
    lines.push(JSON.stringify([
      Math.max(safeDurationMs / 1000, 0.6),
      'o',
      '\r\n[reconstructed cast: event timestamps are synthetic]\r\n'
    ]));
  }

  const castContent = lines.join('\n') + '\n';
  // Casts routinely contain the captured flag: owner-only.
  await writePrivateFile(filePath, castContent, 'utf8');

  logger.info('CTF_CLIENT:RECORDER', `Recorded solve replay session to ${filePath}`);
  return {
    filePath,
    filename,
    durationMs: safeDurationMs,
    synthetic,
    runner: synthetic ? 'none' : 'reconstructed-from-supplied-output',
    timestampsSynthetic: true,
    content: castContent
  };
}

/**
 * Compiles a solution bundle and cryptographically seals it into the Merkle Evidence Ledger
 * @param {Object} options
 * @param {string} options.teamId
 * @param {string} options.challengeId
 * @param {string} options.flag
 * @param {string} [options.solveScriptContent='']
 * @param {string} [options.writeupContent='']
 * @param {string} [options.sessionCastContent='']
 * @param {string} [options.outputDir='./ctf-workspace/vault']
 * @param {string|null} [options.ledgerDir=null]
 */
export async function sealSolveEvidence({
  teamId,
  challengeId,
  flag,
  solveScriptContent = '',
  writeupContent = '',
  sessionCastContent = '',
  outputDir = './ctf-workspace/vault',
  ledgerDir = null
} = {}) {
  if (!teamId || !challengeId || !flag) {
    throw new Error('teamId, challengeId, and flag are required to seal solve evidence');
  }

  const absDir = path.resolve(outputDir);
  await fs.mkdir(absDir, { recursive: true });

  // 1. Calculate cryptographic SHA-256 hashes of all artifacts
  const solveScriptHash = crypto.createHash('sha256').update(solveScriptContent || '').digest('hex');
  const writeupHash = crypto.createHash('sha256').update(writeupContent || '').digest('hex');
  const sessionCastHash = crypto.createHash('sha256').update(sessionCastContent || '').digest('hex');
  const flagHash = crypto.createHash('sha256').update(flag.trim()).digest('hex');

  const receiptId = 'rcpt_' + crypto.randomBytes(6).toString('hex');
  const timestamp = new Date().toISOString();

  // 2. Build immutable evidence payload. Only the flag hash is sealed:
  // the raw flag must never enter the append-only ledger or the on-disk
  // manifest, where it could never be scrubbed from the chain.
  const evidencePayload = {
    receiptId,
    teamId,
    challengeId,
    flagHash,
    solveScriptHash,
    writeupHash,
    sessionCastHash,
    sealedAt: timestamp
  };

  // 3. Ingest into Cryptographic Merkle Ledger. appendLedgerEntry takes
  // positional arguments (entryType, payload, signerInfo, options); the
  // previous object-style call threw on every seal and the error was
  // swallowed, so no seal ever reached the ledger while the receipt
  // claimed a Merkle anchor. Failures are now recorded honestly on the
  // seal record (ledgerAnchored: false) instead of being papered over
  // with a bare fallback hash.
  const sealLedgerDir = ledgerDir || path.join(getVigilanteConfigDir(), 'ledger');
  let ledgerEntry = null;
  let ledgerError = null;
  let merkleRoot = null;
  try {
    const { appendLedgerEntry, getLedgerEntries, buildMerkleRoot } = await import('./ledger.js');
    ledgerEntry = await appendLedgerEntry(
      'CTF_SOLVE_EVIDENCE',
      evidencePayload,
      { id: 'ctf-client', role: 'Participant' },
      { ledgerDir: sealLedgerDir }
    );
    const allEntries = await getLedgerEntries(sealLedgerDir);
    merkleRoot = buildMerkleRoot(allEntries).root;
  } catch (err) {
    ledgerError = err.message;
    logger.warn('CTF_CLIENT:LEDGER', `Ledger append warning: ${err.message}`);
  }

  // 4. Save sealed manifest (0600: solve-evidence record)
  const manifestFile = resolvePathInside(absDir, `${receiptId}-seal.json`);
  const fullSealRecord = {
    ...evidencePayload,
    ledgerAnchored: Boolean(ledgerEntry),
    ledgerError,
    merkleIndex: ledgerEntry?.index ?? null,
    merkleEntryHash: ledgerEntry?.entryHash ?? null,
    merkleRoot
  };

  await writePrivateFile(manifestFile, JSON.stringify(fullSealRecord, null, 2), 'utf8');

  // 5. Attempt GPG signature if enabled
  let isSigned = false;
  let signaturePath = null;
  const cfg = loadConfig();
  if (cfg.gpg?.enabled) {
    try {
      const sigRes = await signFile(manifestFile, { keyId: cfg.gpg.keyId });
      signaturePath = sigRes.signaturePath;
      isSigned = true;
    } catch {
      // Ignore if gpg not configured
    }
  }

  logger.info('CTF_CLIENT:SEAL', `Sealed solve evidence receipt '${receiptId}' (Merkle Hash: ${fullSealRecord.merkleEntryHash})`);

  return {
    ...fullSealRecord,
    manifestFile,
    signaturePath,
    isSigned
  };
}
