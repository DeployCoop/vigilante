import { copyToClipboard } from '../src/utils/clipboard.js';
import { stripAnsi, redactSecrets } from '../src/ui/ClipboardManager.js';
import { execa } from 'execa';

async function runTests() {
  console.log('🧪 Testing Clipboard System...');

  // Test 1: stripAnsi
  const ansiText = '\x1b[32m✔ Hello \x1b[1mWorld\x1b[0m';
  const clean = stripAnsi(ansiText);
  if (clean !== '✔ Hello World') {
    throw new Error(`stripAnsi failed: got "${clean}"`);
  }
  console.log('✔ Test 1 passed: stripAnsi cleans ANSI escape codes properly.');

  // Test 2: copyToClipboard
  const testPayload = 'https://siem.vigilante.local/app/security-analytics';
  const res = await copyToClipboard(testPayload);
  console.log('✔ Test 2 result:', res);

  // If wl-paste is available, verify clipboard contents
  try {
    const { stdout } = await execa('wl-paste', { timeout: 1000 });
    if (stdout.trim() === testPayload) {
      console.log('✔ Test 3 passed: wl-paste successfully retrieved copied payload from system clipboard!');
    } else {
      console.log(`ℹ Clipboard content: ${stdout.trim()}`);
    }
  } catch (err) {
    console.log('ℹ wl-paste check skipped or failed:', err.message);
  }

  // Test 4: redactSecrets (R62) — the toast echo must never display a
  // secret, while non-secret text passes through unchanged.
  const secretCases = [
    ['password=hunter2', 'password=[REDACTED]'],
    ['api_key=sk-live-abcdef', 'api_key=[REDACTED]'],
    ['AKIAIOSFODNN7EXAMPLE', '[REDACTED AWS KEY]'],
    ['ghp_abcdefghij1234567890', '[REDACTED TOKEN]'],
    ['Bearer abcdef123456', 'Bearer [REDACTED]'],
    ['-----BEGIN RSA PRIVATE KEY-----\nMIIEow==\n-----END RSA PRIVATE KEY-----', '[REDACTED PRIVATE KEY]']
  ];
  for (const [input, expected] of secretCases) {
    const redacted = redactSecrets(input);
    if (!redacted.includes(expected)) {
      throw new Error(`redactSecrets failed for ${JSON.stringify(input)}: got ${JSON.stringify(redacted)}, expected to include ${JSON.stringify(expected)}`);
    }
    if (redacted.includes('hunter2') || redacted.includes('sk-live-abcdef') || redacted.includes('AKIAIOSFODNN7EXAMPLE') || redacted.includes('ghp_abcdefghij') || redacted.includes('MIIEow')) {
      throw new Error(`redactSecrets leaked the secret value for ${JSON.stringify(input)}: ${JSON.stringify(redacted)}`);
    }
  }
  const plain = redactSecrets('Cluster: axonwall-k3s, pods: 12 running');
  if (plain !== 'Cluster: axonwall-k3s, pods: 12 running') {
    throw new Error(`redactSecrets must leave non-secret text unchanged, got ${JSON.stringify(plain)}`);
  }
  console.log('✔ Test 4 passed: redactSecrets redacts passwords, API keys, AWS keys, GitHub tokens, Bearer tokens, and PEM keys in toast text.');

  console.log('🎉 All Clipboard tests completed successfully!');
}

runTests().catch(err => {
  console.error('✖ Tests failed:', err);
  process.exit(1);
});
