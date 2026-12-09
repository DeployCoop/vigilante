import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { runAuthzCli } from '../packages/vigilante_lib/src/cli/authz.js';
import { loadAuthzStore } from '../packages/vigilante_lib/src/engine/authz.js';
import { getVigilanteAuthzFile } from '../packages/vigilante_lib/src/engine/config.js';

async function runTests() {
  console.log('🧪 Testing authz CLI secret handling (R61: no secrets on argv)...');

  const tempXdg = path.join(os.tmpdir(), `vigilante-authz-cli-test-${Math.random().toString(36).slice(2, 8)}`);
  await fs.mkdir(tempXdg, { recursive: true });
  const oldXdg = process.env.XDG_CONFIG_HOME;
  const oldPw = process.env.VIGILANTE_AUTHZ_PASSWORD;
  const oldToken = process.env.VIGILANTE_AUTHZ_TOKEN;
  const oldAuthz = process.env.VIGILANTE_AUTHZ;
  process.env.XDG_CONFIG_HOME = tempXdg;
  delete process.env.VIGILANTE_AUTHZ_PASSWORD;
  delete process.env.VIGILANTE_AUTHZ_TOKEN;
  delete process.env.VIGILANTE_AUTHZ;

  const captured = [];
  const origLog = console.log;
  const origErr = console.error;
  console.log = (...a) => { captured.push(a.join(' ')); };
  console.error = (...a) => { captured.push(a.join(' ')); };

  try {
    const authzFile = getVigilanteAuthzFile();

    // Test 1: init refuses --password on argv and creates nothing.
    let rc = await runAuthzCli(['init', '--name', 'Owner', '--password', 'hunter2']);
    if (rc !== 1) throw new Error(`init --password should exit 1, got ${rc}`);
    if (!captured.some((l) => l.includes('no longer accepts a password or token on the command line'))) {
      throw new Error('init --password refusal message missing');
    }
    if (await fs.access(authzFile).then(() => true).catch(() => false)) {
      throw new Error('init --password must not create the store');
    }
    origLog('✔ Test 1 passed: init --password refused, no store created.');

    // Test 2: init refuses the --token=... spelling too.
    captured.length = 0;
    rc = await runAuthzCli(['init', '--token=abc123']);
    if (rc !== 1) throw new Error(`init --token=... should exit 1, got ${rc}`);
    origLog('✔ Test 2 passed: init --token=... refused.');

    // Test 3: init with $VIGILANTE_AUTHZ_PASSWORD creates the owner.
    captured.length = 0;
    process.env.VIGILANTE_AUTHZ_PASSWORD = 'correct-horse-battery-staple';
    rc = await runAuthzCli(['init', '--name', 'Owner']);
    delete process.env.VIGILANTE_AUTHZ_PASSWORD;
    if (rc !== 0) throw new Error(`init with env password should exit 0, got ${rc}: ${captured.join('\n')}`);
    const loaded = loadAuthzStore(authzFile);
    if (loaded.state !== 'ready' || loaded.store.principals.length !== 1 || loaded.store.principals[0].role !== 'owner') {
      throw new Error(`Expected one owner principal, got: ${JSON.stringify(loaded.store?.principals)}`);
    }
    const ownerId = loaded.store.principals[0].id;
    origLog('✔ Test 3 passed: init with $VIGILANTE_AUTHZ_PASSWORD created the owner principal.');

    // Test 4: rotate refuses --password on argv.
    captured.length = 0;
    rc = await runAuthzCli(['rotate', ownerId, '--password', 'hunter2']);
    if (rc !== 1) throw new Error(`rotate --password should exit 1, got ${rc}`);
    origLog('✔ Test 4 passed: rotate --password refused.');

    // Test 5: rotate with $VIGILANTE_AUTHZ_PASSWORD succeeds.
    captured.length = 0;
    process.env.VIGILANTE_AUTHZ_PASSWORD = 'another-strong-passphrase';
    rc = await runAuthzCli(['rotate', ownerId]);
    delete process.env.VIGILANTE_AUTHZ_PASSWORD;
    if (rc !== 0) throw new Error(`rotate with env password should exit 0, got ${rc}: ${captured.join('\n')}`);
    origLog('✔ Test 5 passed: rotate with $VIGILANTE_AUTHZ_PASSWORD succeeded.');

    // Test 6: check refuses the old two-positional form.
    captured.length = 0;
    rc = await runAuthzCli(['check', 'some-token', 'cluster:read']);
    if (rc !== 1) throw new Error(`check <token> <permission> should exit 1, got ${rc}`);
    if (!captured.some((l) => l.includes('VIGILANTE_AUTHZ_TOKEN=<token>'))) {
      throw new Error('check two-positional refusal should show the new usage');
    }
    origLog('✔ Test 6 passed: check <token> <permission> refused with the new usage.');

    // Test 7: check with a token from $VIGILANTE_AUTHZ_TOKEN runs the
    // decision (DENIED for a wrong token, ALLOWED for the real one).
    // Init a fresh store with a KNOWN token via env (no stdin read).
    const tempXdg2 = path.join(os.tmpdir(), `vigilante-authz-cli-test-${Math.random().toString(36).slice(2, 8)}`);
    await fs.mkdir(tempXdg2, { recursive: true });
    process.env.XDG_CONFIG_HOME = tempXdg2;
    captured.length = 0;
    process.env.VIGILANTE_AUTHZ_TOKEN = 'test-owner-token-abc123';
    rc = await runAuthzCli(['init', '--name', 'Owner']);
    delete process.env.VIGILANTE_AUTHZ_TOKEN;
    if (rc !== 0) throw new Error(`second init should exit 0, got ${rc}`);
    const token = 'test-owner-token-abc123';

    captured.length = 0;
    process.env.VIGILANTE_AUTHZ_TOKEN = 'definitely-not-the-token';
    rc = await runAuthzCli(['check', 'cluster:read']);
    delete process.env.VIGILANTE_AUTHZ_TOKEN;
    if (rc !== 1) throw new Error(`check with a wrong token should exit 1 (DENIED), got ${rc}`);
    if (!captured.some((l) => l.includes('DENIED'))) throw new Error('check with a wrong token should print DENIED');

    captured.length = 0;
    process.env.VIGILANTE_AUTHZ_TOKEN = token;
    rc = await runAuthzCli(['check', 'cluster:read']);
    delete process.env.VIGILANTE_AUTHZ_TOKEN;
    if (rc !== 0) throw new Error(`check with the owner token should exit 0 (ALLOWED), got ${rc}: ${captured.join('\n')}`);
    if (!captured.some((l) => l.includes('ALLOWED'))) throw new Error('check with the owner token should print ALLOWED');
    origLog('✔ Test 7 passed: check reads the token from $VIGILANTE_AUTHZ_TOKEN (DENIED wrong, ALLOWED right).');

    // Test 8: ldap-test argv refusal is unchanged by the generalization.
    captured.length = 0;
    rc = await runAuthzCli(['ldap-test', 'alice', 'hunter2']);
    if (rc !== 1) throw new Error(`ldap-test with a positional password should exit 1, got ${rc}`);
    origLog('✔ Test 8 passed: ldap-test positional password still refused.');

    origLog('🎉 All authz CLI secret-handling tests passed successfully!');
  } finally {
    console.log = origLog;
    console.error = origErr;
    if (oldXdg === undefined) delete process.env.XDG_CONFIG_HOME; else process.env.XDG_CONFIG_HOME = oldXdg;
    if (oldPw === undefined) delete process.env.VIGILANTE_AUTHZ_PASSWORD; else process.env.VIGILANTE_AUTHZ_PASSWORD = oldPw;
    if (oldToken === undefined) delete process.env.VIGILANTE_AUTHZ_TOKEN; else process.env.VIGILANTE_AUTHZ_TOKEN = oldToken;
    if (oldAuthz === undefined) delete process.env.VIGILANTE_AUTHZ; else process.env.VIGILANTE_AUTHZ = oldAuthz;
    await fs.rm(tempXdg, { recursive: true, force: true });
  }
}

runTests().catch((err) => {
  console.error('❌ authz CLI test failure:', err);
  process.exit(1);
});
