import assert from 'node:assert';
import path from 'node:path';
import fs from 'node:fs/promises';
import os from 'node:os';
import {
  initCtfWorkspace,
  submitLocalFlag,
  generateSignedWriteup,
  recordSolveSession,
  sealSolveEvidence
} from '../src/engine/ctf-client.js';
import { TournamentEngine } from '../src/engine/tournament.js';

// Solve-evidence sealing anchors into the audit ledger, whose signing
// fails closed without a provisioned secret; configure one for this test.
process.env.VIGILANTE_LEDGER_SECRET = 'test-ledger-secret';

console.log('🧪 Testing CTF Participant Client (Workspace Scaffolder & Writeup Generator)...');

// Test 1: Workspace Scaffolding
const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-ctf-test-'));
const sampleChallenges = [
  { id: 'web-sqli', name: 'SQL Injection Portal', category: 'web', port: 8080 },
  { id: 'pwn-rop', name: 'ROP Arena', category: 'pwn', port: 31338 },
  { id: 'crypto-rsa', name: 'RSA Oracle', category: 'crypto', port: 20001 }
];

const initResult = await initCtfWorkspace({
  targetDir: tmpDir,
  tournamentTitle: 'Vigilante Cup',
  teamName: 'HackersAnonymous',
  teamToken: 'tk_secret_do_not_persist',
  challenges: sampleChallenges
});

assert.strictEqual(initResult.scaffoldedCount, 3);
assert.strictEqual(initResult.teamTokenPersisted, false);
const configRaw = await fs.readFile(path.join(tmpDir, '.vigilante-ctf.json'), 'utf8');
const parsedConfig = JSON.parse(configRaw);
assert.strictEqual(parsedConfig.teamName, 'HackersAnonymous');
assert.ok(!configRaw.includes('tk_secret_do_not_persist'), 'teamToken must not be persisted');
assert.strictEqual(parsedConfig.teamToken, undefined);
assert.strictEqual((await fs.stat(path.join(tmpDir, '.vigilante-ctf.json'))).mode & 0o777, 0o600);

// Check that README.md and solve.py exist
const pwnSolve = await fs.readFile(path.join(tmpDir, 'pwn', 'pwn-rop', 'solve.py'), 'utf8');
assert.ok(pwnSolve.includes('from pwn import *'), 'Pwn template must include pwntools');

const webExploit = await fs.readFile(path.join(tmpDir, 'web', 'web-sqli', 'exploit.py'), 'utf8');
assert.ok(webExploit.includes('import requests'), 'Web template must include requests');

console.log('✔ Test 1 passed: Workspace scaffolding generated directory tree and solve boilerplate.');

// Test 2: Local flag submission against TournamentEngine
const engine = new TournamentEngine();
const team = engine.registerTeam({ name: 'HackersAnonymous' });
engine.addChallenge({ id: 'web-sqli', name: 'SQLi', defaultFlag: 'VIGILANTE{sqli_win}', isDynamicFlag: false });
engine.start();

const submitResult = await submitLocalFlag({
  challengeId: 'web-sqli',
  flag: 'VIGILANTE{sqli_win}',
  tournamentEngine: engine,
  teamId: team.id
});
assert.strictEqual(submitResult.success, true);
assert.ok(submitResult.points > 0);
console.log(`✔ Test 2 passed: Local flag submission evaluated and awarded ${submitResult.points} points.`);

// Test 3: Writeup generation
const writeupDir = path.join(tmpDir, 'writeups');
const writeupRes = await generateSignedWriteup({
  challengeId: 'web-sqli',
  challengeName: 'SQL Injection Portal',
  category: 'web',
  author: 'Alice',
  teamName: 'HackersAnonymous',
  vulnerabilityDescription: 'Unsanitized input in search parameter allowed UNION SELECT injection.',
  exploitScript: "s.get('http://target/search?q=\\' UNION SELECT flag FROM secrets--')",
  flag: 'VIGILANTE{sqli_win}',
  outputDir: writeupDir
});

assert.ok(writeupRes.filePath);
const writeupContent = await fs.readFile(writeupRes.filePath, 'utf8');
assert.ok(writeupContent.includes('VIGILANTE{sqli_win}'));
assert.ok(writeupContent.includes('UNION SELECT'));
assert.strictEqual((await fs.stat(writeupRes.filePath)).mode & 0o777, 0o600, 'flag-bearing writeup is 0600');
console.log('✔ Test 3 passed: Solution writeup compiled in Markdown.');

// Test 4: Asciinema PoC Session Recording
const castDir = path.join(tmpDir, 'casts');
const castRes = await recordSolveSession({
  challengeId: 'web-sqli',
  command: 'python3 exploit.py',
  output: '[+] Connected\n[+] Found flag: VIGILANTE{sqli_win}',
  durationMs: 800,
  outputDir: castDir
});

assert.ok(castRes.filePath);
assert.ok(castRes.content.includes('"version":2'));
assert.ok(castRes.content.includes('python3 exploit.py'));
assert.ok(castRes.content.includes('VIGILANTE{sqli_win}'));
assert.strictEqual(castRes.synthetic, false);
assert.strictEqual(castRes.timestampsSynthetic, true);
assert.strictEqual((await fs.stat(castRes.filePath)).mode & 0o777, 0o600, 'flag-bearing cast is 0600');
console.log('✔ Test 4 passed: Asciinema v2 solve replay recording generated.');

// Test 5: Cryptographic Merkle Evidence Sealing
const vaultDir = path.join(tmpDir, 'vault');
const sealRes = await sealSolveEvidence({
  teamId: team.id,
  challengeId: 'web-sqli',
  flag: 'VIGILANTE{sqli_win}',
  solveScriptContent: "import requests; print('VIGILANTE{sqli_win}')",
  writeupContent,
  sessionCastContent: castRes.content,
  outputDir: vaultDir
});

assert.ok(sealRes.receiptId.startsWith('rcpt_'));
assert.strictEqual(sealRes.teamId, team.id);
assert.strictEqual(sealRes.challengeId, 'web-sqli');
assert.ok(sealRes.solveScriptHash.length === 64);
assert.ok(sealRes.merkleEntryHash.length >= 32);
assert.ok(sealRes.manifestFile);
const sealRaw = await fs.readFile(sealRes.manifestFile, 'utf8');
const sealJson = JSON.parse(sealRaw);
assert.strictEqual(sealJson.flag, undefined, 'raw flag must not be in the seal manifest');
assert.ok(!sealRaw.includes('VIGILANTE{sqli_win}'), 'raw flag must not appear anywhere in the manifest');
assert.strictEqual(sealRes.flag, undefined, 'raw flag must not be echoed in the seal result');
assert.ok(/^[0-9a-f]{64}$/.test(sealJson.flagHash), 'flagHash is sealed instead');
assert.strictEqual((await fs.stat(sealRes.manifestFile)).mode & 0o777, 0o600, 'seal manifest is 0600');
console.log('✔ Test 5 passed: Cryptographic Merkle solve evidence sealed and verified.');

// Test 6: A-6 scaffolding injection — hostile tournamentUrl/name/category/id/port
{
  const evilDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-ctf-evil-'));
  try {
    const evil = await initCtfWorkspace({
      targetDir: evilDir,
      tournamentUrl: 'https://x.example"\nimport os; os.system("id") #',
      teamName: 'Evil',
      challenges: [
        { id: '../../escape', name: 'Pwn\nimport os; os.system("id")', category: 'pwn', port: 31337 },
        { id: 'web-x', name: 'Web', category: 'web', port: '8080' },
        { id: 'cat-escape', name: 'Cat', category: '../../web', port: 8080 }
      ]
    });
    assert.strictEqual(evil.scaffoldedCount, 3);
    // Nothing escaped the workspace root.
    const entries = await fs.readdir(evilDir);
    assert.ok(!entries.includes('escape'));
    assert.ok(entries.includes('.._.._web'), 'traversal category sanitized to one component');
    const solvePy = await fs.readFile(path.join(evilDir, 'pwn', '.._.._escape', 'solve.py'), 'utf8');
    assert.ok(solvePy, 'sanitized challenge dir exists inside workspace');
    // The injected payload is inert inside a JSON/Python string literal:
    // no line of generated code starts with the injected statement.
    for (const line of solvePy.split('\n')) {
      assert.ok(!line.startsWith('import os;'), `injected code line leaked: ${line}`);
    }
    assert.ok(solvePy.includes('HOST = "x.example\\"'), 'HOST is an escaped string literal');
    const exploitPy = await fs.readFile(path.join(evilDir, 'web', 'web-x', 'exploit.py'), 'utf8');
    assert.ok(exploitPy.includes(':8080"'), 'numeric-string port is validated and embedded');
    // Non-numeric port fails closed.
    await assert.rejects(
      initCtfWorkspace({
        targetDir: evilDir,
        challenges: [{ id: 'bad', name: 'Bad', category: 'pwn', port: '31337; import os' }]
      }),
      /Invalid challenge port/
    );
    console.log('✔ Test 6 passed: scaffolding escapes code injection and contains traversal ids/categories.');
  } finally {
    await fs.rm(evilDir, { recursive: true, force: true });
  }
}

// Test 7: A-26 recorder without real output is marked synthetic, no invented success
{
  const synthRes = await recordSolveSession({
    challengeId: 'web-sqli',
    outputDir: castDir
  });
  assert.strictEqual(synthRes.synthetic, true);
  assert.strictEqual(synthRes.runner, 'none');
  const header = JSON.parse(synthRes.content.split('\n')[0]);
  assert.strictEqual(header.synthetic, true);
  assert.ok(header.title.includes('SYNTHETIC'));
  assert.ok(!synthRes.content.includes('Solve completed successfully'));
  assert.ok(!synthRes.content.includes('Exploit finished'));
  console.log('✔ Test 7 passed: output-less cast is marked synthetic with no invented success.');
}

// Cleanup
await fs.rm(tmpDir, { recursive: true, force: true });

console.log('\n🎉 All CTF Participant Client tests passed successfully!\n');
