import assert from 'node:assert';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {
  syncHosts,
  removeHosts,
  generateManagedBlock,
  validateManagedEntry,
  BLOCK_START,
  BLOCK_END
} from '../src/engine/hosts.js';

async function runTests() {
  console.log('🧪 Testing Hosts Sync Validation (R15)...');

  const tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-hosts-sync-'));
  try {
    // Test 1: syncHosts rejects a newline-injected domain/hostname (R15).
    // The old code built the block inline and bypassed generateManagedBlock,
    // so a newline in a domain wrote arbitrary /etc/hosts lines as root.
    const hostsPath1 = path.join(tempDir, 'hosts-1');
    await fs.writeFile(hostsPath1, '127.0.0.1 localhost\n', 'utf8');
    await assert.rejects(
      () => syncHosts({ domain: 'evil.local\n127.0.0.1 pwned.local', hostsPath: hostsPath1 }),
      /Invalid hostname/
    );
    await assert.rejects(
      () => syncHosts({ domain: 'vigilante.local', hostnames: ['ok.local', 'bad host.local'], hostsPath: hostsPath1 }),
      /Invalid hostname/
    );
    const untouched = await fs.readFile(hostsPath1, 'utf8');
    assert.strictEqual(untouched, '127.0.0.1 localhost\n', 'A rejected sync must not touch the hosts file');
    console.log('✔ Test 1 passed: syncHosts rejects newline/whitespace-injected domains and hostnames without touching the file.');

    // Test 2: syncHosts rejects an invalid IP.
    const hostsPath2 = path.join(tempDir, 'hosts-2');
    await fs.writeFile(hostsPath2, '127.0.0.1 localhost\n', 'utf8');
    await assert.rejects(
      () => syncHosts({ domain: 'vigilante.local', ip: 'not-an-ip', hostsPath: hostsPath2 }),
      /Invalid IP address/
    );
    await assert.rejects(
      () => syncHosts({ domain: 'vigilante.local', ip: '127.0.0.1\n127.0.0.1 evil.local', hostsPath: hostsPath2 }),
      /Invalid IP address/
    );
    console.log('✔ Test 2 passed: syncHosts rejects invalid and newline-injected IPs.');

    // Test 3: syncHosts preserves other domains' entries and drops
    // invalid preserved entries (R15). Invalid entries live inside
    // vigilante's own managed block, so dropping them repairs the block
    // instead of writing the poison back verbatim.
    const hostsPath3 = path.join(tempDir, 'hosts-3');
    await fs.writeFile(hostsPath3, [
      '127.0.0.1 localhost',
      BLOCK_START,
      '127.0.0.1 good.other.local',
      '999.999.999.999 bad-ip.other.local',
      '127.0.0.1 foo_bar.other.local',
      '127.0.0.1 stale.vigilante.local',
      BLOCK_END,
      ''
    ].join('\n'), 'utf8');
    const warnings = [];
    const res = await syncHosts({ domain: 'vigilante.local', hostsPath: hostsPath3, onLog: (msg) => warnings.push(msg) });
    assert.strictEqual(res.updated, true);
    const content3 = await fs.readFile(hostsPath3, 'utf8');
    assert.ok(content3.includes('127.0.0.1 good.other.local'), 'Valid preserved entry must survive the sync');
    assert.ok(!content3.includes('bad-ip.other.local'), 'Preserved entry with an invalid IP must be dropped');
    assert.ok(!content3.includes('foo_bar.other.local'), 'Preserved entry with an invalid hostname must be dropped');
    assert.ok(content3.includes('127.0.0.1 vigilante.local'), 'Target domain must be synced');
    assert.ok(!content3.includes('stale.vigilante.local'), 'This domain\'s stale entries must be replaced');
    assert.ok(warnings.some(w => w.includes('Dropping invalid preserved hosts entry')), 'Dropping an invalid preserved entry must be logged');
    console.log('✔ Test 3 passed: syncHosts preserves valid entries and drops invalid preserved entries with a warning.');

    // Test 4: generateManagedBlock / validateManagedEntry still throw on
    // invalid input (the validation syncHosts now routes through).
    assert.throws(() => generateManagedBlock(['evil.local\n1.2.3.4 bad.example']), /Invalid hostname/);
    assert.throws(() => generateManagedBlock(['ok.local'], 'not-an-ip'), /Invalid IP/);
    assert.throws(() => generateManagedBlock(['-leading-dash.local']), /Invalid hostname/);
    assert.throws(() => validateManagedEntry('127.0.0.1', 'bad host'), /Invalid hostname/);
    const block = generateManagedBlock(['siem.vigilante.local'], '127.0.0.1');
    assert.ok(block.includes(BLOCK_START) && block.includes(BLOCK_END));
    assert.ok(block.includes('127.0.0.1 siem.vigilante.local'));
    console.log('✔ Test 4 passed: generateManagedBlock/validateManagedEntry validate IP and hostnames.');

    // Test 5: removeHosts domain-scoped rebuild also validates preserved
    // entries instead of writing them back verbatim.
    const hostsPath5 = path.join(tempDir, 'hosts-5');
    await fs.writeFile(hostsPath5, [
      '127.0.0.1 localhost',
      BLOCK_START,
      '127.0.0.1 alpha.vigilante.local',
      '127.0.0.1 keep.other.local',
      '999.999.999.999 bad.other.local',
      BLOCK_END,
      ''
    ].join('\n'), 'utf8');
    const removed = await removeHosts({ domain: 'vigilante.local', hostsPath: hostsPath5, onLog: () => {} });
    assert.strictEqual(removed.removed, true);
    const content5 = await fs.readFile(hostsPath5, 'utf8');
    assert.ok(!content5.includes('alpha.vigilante.local'), 'Removed domain entries must be gone');
    assert.ok(content5.includes('127.0.0.1 keep.other.local'), 'Other domains must survive a domain-scoped removal');
    assert.ok(!content5.includes('bad.other.local'), 'Invalid preserved entries must be dropped by the rebuild');
    console.log('✔ Test 5 passed: removeHosts domain-scoped rebuild validates preserved entries.');

    console.log('🎉 ALL 5 HOSTS SYNC VALIDATION TESTS PASSED SUCCESSFULLY!\n');
  } finally {
    await fs.rm(tempDir, { recursive: true, force: true });
  }
}

runTests().catch(err => {
  console.error('❌ Hosts sync test failed:', err);
  process.exit(1);
});
