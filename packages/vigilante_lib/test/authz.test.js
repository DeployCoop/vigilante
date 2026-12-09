import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {
  PERMISSIONS,
  ROLES,
  ROLE_PERMISSIONS,
  generateToken,
  hashToken,
  hashPassword,
  verifyPasswordOrToken,
  resolvePrincipalByToken,
  loadAuthzStore,
  saveAuthzStore,
  initOwner,
  addPrincipal,
  updatePrincipal,
  removePrincipal,
  rotatePrincipalToken,
  createSession,
  resolvePrincipalBySession,
  revokeSession,
  assertNotLastOwner,
  decide,
  invalidateAuthzCache,
  getBootstrapToken,
  verifyBootstrapToken,
  consumeBootstrapToken,
  ensureBootstrapOwnerPrincipal,
  AuthzInvariantError
} from '../src/engine/authz.js';


test('authz token generation and hashing', () => {
  const token = generateToken();
  assert.ok(token.startsWith('vig_'), 'Token starts with vig_');
  const hashed = hashToken(token);
  assert.ok(hashed.startsWith('sha256:'), 'Hash starts with sha256:');
  assert.ok(verifyPasswordOrToken(token, hashed), 'Valid token verifies');
  assert.ok(!verifyPasswordOrToken('vig_wrongtoken', hashed), 'Invalid token fails');
});

test('authz scrypt password hashing', () => {
  const pw = 'superSecretPassword123!';
  const hashed = hashPassword(pw);
  assert.ok(hashed.startsWith('scrypt:'), 'Hash starts with scrypt:');
  assert.ok(verifyPasswordOrToken(pw, hashed), 'Valid password verifies');
  assert.ok(!verifyPasswordOrToken('wrongPassword123!', hashed), 'Wrong password fails');
});

test('authz bootstrap token generate/verify/consume (R03)', () => {
  const first = getBootstrapToken();
  assert.ok(first.token && first.token.length >= 32, 'minted token is random');
  assert.equal(first.generated, true);
  const second = getBootstrapToken();
  assert.equal(second.token, first.token, 'token stable across calls');
  assert.equal(verifyBootstrapToken(first.token), true);
  assert.equal(verifyBootstrapToken('not-the-token'), false);
  assert.equal(verifyBootstrapToken(''), false);
  assert.equal(verifyBootstrapToken(null), false);
  consumeBootstrapToken();
  const third = getBootstrapToken();
  assert.notEqual(third.token, first.token, 'consume mints a fresh token');
});

test('authz bootstrap token env override (R03)', () => {
  const prev = process.env.VIGILANTE_BOOTSTRAP_TOKEN;
  process.env.VIGILANTE_BOOTSTRAP_TOKEN = 'test-env-bootstrap-token';
  try {
    const got = getBootstrapToken();
    assert.equal(got.token, 'test-env-bootstrap-token');
    assert.equal(got.generated, false);
    assert.equal(verifyBootstrapToken('test-env-bootstrap-token'), true);
    assert.equal(verifyBootstrapToken('wrong'), false);
    consumeBootstrapToken();
    assert.equal(
      getBootstrapToken().token,
      'test-env-bootstrap-token',
      'env token is configuration, not consumed'
    );
  } finally {
    if (prev === undefined) delete process.env.VIGILANTE_BOOTSTRAP_TOKEN;
    else process.env.VIGILANTE_BOOTSTRAP_TOKEN = prev;
  }
});

test('authz bootstrap-owner materialization (R26)', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-authz-r26-'));
  const testFile = path.join(tmpDir, 'authz.yaml');
  try {
    const first = await ensureBootstrapOwnerPrincipal(testFile);
    assert.equal(first.id, 'bootstrap-owner');
    assert.equal(first.role, 'owner');
    assert.equal(first.kind, 'service');

    const second = await ensureBootstrapOwnerPrincipal(testFile);
    assert.equal(second.id, 'bootstrap-owner');
    const loaded = loadAuthzStore(testFile);
    assert.equal(
      loaded.store.principals.filter(p => p.id === 'bootstrap-owner').length,
      1,
      'no duplicate bootstrap owner'
    );

    // A session can now be created for it (the old code threw here → 500).
    const sess = await createSession('bootstrap-owner', testFile);
    assert.ok(sess.sessionToken.startsWith('vig_sess_'));
    const resolved = resolvePrincipalBySession(loadAuthzStore(testFile).store, sess.sessionToken);
    assert.equal(resolved.principal.id, 'bootstrap-owner');
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('authz disabled warning logged once (R22)', () => {
  const prev = process.env.VIGILANTE_AUTHZ;
  const origWarn = console.warn;
  const warnings = [];
  console.warn = (...args) => {
    warnings.push(args.join(' '));
  };
  try {
    process.env.VIGILANTE_AUTHZ = 'off';
    loadAuthzStore('/nonexistent/authz.yaml');
    loadAuthzStore('/nonexistent/authz.yaml');
    const hits = warnings.filter(w => w.includes('VIGILANTE_AUTHZ=off'));
    assert.equal(hits.length, 1, 'disabled warning logged exactly once');
    assert.equal(loadAuthzStore('/nonexistent/authz.yaml').state, 'disabled');
  } finally {
    console.warn = origWarn;
    if (prev === undefined) delete process.env.VIGILANTE_AUTHZ;
    else process.env.VIGILANTE_AUTHZ = prev;
  }
});

test('authz token resolution fast path (R24)', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-authz-r24-'));
  const testFile = path.join(tmpDir, 'authz.yaml');
  try {
    await initOwner({ name: 'Owner' }, testFile);
    // Scrypt-hashed principal FIRST in store order, token principal second.
    const pwRes = await addPrincipal({ name: 'Pw User', role: 'viewer' }, testFile);
    await rotatePrincipalToken(pwRes.principal.id, { password: 'correctHorseBatteryStaple1' }, testFile);
    const tokRes = await addPrincipal({ name: 'Token Svc', kind: 'service', role: 'viewer' }, testFile);
    const loaded = loadAuthzStore(testFile);
    const byToken = resolvePrincipalByToken(loaded.store, tokRes.token);
    assert.equal(byToken?.id, tokRes.principal.id, 'sha256 token resolves');
    const byPassword = resolvePrincipalByToken(loaded.store, 'correctHorseBatteryStaple1');
    assert.equal(byPassword?.id, pwRes.principal.id, 'scrypt password resolves');
    assert.equal(resolvePrincipalByToken(loaded.store, 'vig_nope'), null);
    assert.equal(resolvePrincipalByToken(loaded.store, 'wrongPassword123!'), null);
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('authz scoped grants govern role defaults (R09)', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-authz-r09-'));
  const testFile = path.join(tmpDir, 'authz.yaml');
  try {
    await initOwner({ name: 'Owner' }, testFile);
    // Operator WITH a scoped deploy grant: the scope governs, not the role default.
    const scoped = await addPrincipal(
      {
        name: 'Scoped Op',
        role: 'operator',
        grants: [{ permission: 'modules:deploy', scope: { moduleId: 'wazuh' } }]
      },
      testFile
    );
    // Operator WITHOUT scoped grants: role defaults apply as before.
    const plain = await addPrincipal({ name: 'Plain Op', role: 'operator' }, testFile);
    const loaded = loadAuthzStore(testFile);
    const scopedOp = loaded.store.principals.find(p => p.id === scoped.principal.id);
    const plainOp = loaded.store.principals.find(p => p.id === plain.principal.id);

    const inScope = decide(loaded, scopedOp, 'modules:deploy', { moduleId: 'wazuh' });
    assert.equal(inScope.allowed, true);
    assert.equal(inScope.reason, 'allow_explicit_grant');

    const outOfScope = decide(loaded, scopedOp, 'modules:deploy', { moduleId: 'openvas' });
    assert.equal(outOfScope.allowed, false);
    assert.equal(outOfScope.reason, 'deny_scope');

    const noTarget = decide(loaded, scopedOp, 'modules:deploy', {});
    assert.equal(noTarget.allowed, false);
    assert.equal(noTarget.reason, 'deny_scope');

    const plainAllowed = decide(loaded, plainOp, 'modules:deploy', {});
    assert.equal(plainAllowed.allowed, true);
    assert.equal(plainAllowed.reason, 'allow_role_default');

    // A different permission the scoped operator holds only by role default
    // is unaffected by the modules:deploy scope.
    const otherPerm = decide(loaded, scopedOp, 'scans:run', {});
    assert.equal(otherPerm.allowed, true);
    assert.equal(otherPerm.reason, 'allow_role_default');
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('authz lifecycle, invariants, and decisions in isolated store', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-authz-test-'));
  const testFile = path.join(tmpDir, 'authz.yaml');

  try {
    // 1. Initial state (empty store)
    const initial = loadAuthzStore(testFile);
    assert.equal(initial.state, 'ready');
    assert.equal(initial.store.principals.length, 0);

    // Loopback decision on empty store allows local board
    const localDecision = decide(initial, null, 'cluster:read', {}, { isLoopback: true, source: 'loopback' });
    assert.equal(localDecision.allowed, true);
    assert.equal(localDecision.reason, 'allow_local_board');

    // Non-loopback decision on empty store is denied
    const remoteDecision = decide(initial, null, 'cluster:read', {}, { isLoopback: false, source: 'any' });
    assert.equal(remoteDecision.allowed, false);
    assert.equal(remoteDecision.reason, 'deny_unauthenticated');

    // 2. Init owner
    const initRes = await initOwner({ name: 'Alice Owner' }, testFile);
    assert.equal(initRes.principal.role, 'owner');
    assert.ok(initRes.secret.startsWith('vig_'));

    const loadedAfterInit = loadAuthzStore(testFile);
    assert.equal(loadedAfterInit.store.principals.length, 1);
    const owner = loadedAfterInit.store.principals[0];

    // Cannot init again
    await assert.rejects(
      () => initOwner({ name: 'Bob' }, testFile),
      AuthzInvariantError
    );

    // Cannot delete or disable the last owner
    assert.throws(
      () => assertNotLastOwner(loadedAfterInit.store, owner.id, 'delete'),
      AuthzInvariantError
    );
    await assert.rejects(
      () => removePrincipal(owner.id, testFile),
      AuthzInvariantError
    );
    await assert.rejects(
      () => updatePrincipal(owner.id, { disabled: true }, testFile),
      AuthzInvariantError
    );

    // Owner has all permissions
    const ownerDec = decide(loadedAfterInit, owner, 'users:manage_permissions');
    assert.equal(ownerDec.allowed, true);
    assert.equal(ownerDec.reason, 'allow_owner');

    // 3. Add operator principal
    const opRes = await addPrincipal(
      {
        name: 'Bob Operator',
        role: 'operator',
        kind: 'human'
      },
      testFile
    );
    assert.equal(opRes.principal.role, 'operator');

    let loaded = loadAuthzStore(testFile);
    const bob = loaded.store.principals.find(p => p.id === opRes.principal.id);

    // Operator can deploy modules but cannot manage permissions
    const bobCanDeploy = decide(loaded, bob, 'modules:deploy');
    assert.equal(bobCanDeploy.allowed, true);
    assert.equal(bobCanDeploy.reason, 'allow_role_default');

    const bobCannotManage = decide(loaded, bob, 'users:manage_permissions');
    assert.equal(bobCannotManage.allowed, false);
    assert.equal(bobCannotManage.reason, 'deny_missing_grant');

    // 4. Scoped grants on a viewer
    const viewerRes = await addPrincipal(
      {
        name: 'Charlie Viewer',
        role: 'viewer',
        grants: [
          {
            permission: 'modules:deploy',
            scope: { moduleId: 'wazuh', namespace: 'security' }
          }
        ]
      },
      testFile
    );

    loaded = loadAuthzStore(testFile);
    const charlie = loaded.store.principals.find(p => p.id === viewerRes.principal.id);

    // Scoped grant matches target
    const charlieMatch = decide(loaded, charlie, 'modules:deploy', { moduleId: 'wazuh', namespace: 'security' });
    assert.equal(charlieMatch.allowed, true);
    assert.equal(charlieMatch.reason, 'allow_explicit_grant');

    // Scoped grant fails on different module (R09: scoped grants govern —
    // the denial reason is deny_scope, not deny_missing_grant).
    const charlieMismatch = decide(loaded, charlie, 'modules:deploy', { moduleId: 'openvas', namespace: 'security' });
    assert.equal(charlieMismatch.allowed, false);
    assert.equal(charlieMismatch.reason, 'deny_scope');

    // 5. Explicit revocation
    await updatePrincipal(
      charlie.id,
      { revocations: ['cluster:read'] },
      testFile
    );
    loaded = loadAuthzStore(testFile);
    const charlieUpdated = loaded.store.principals.find(p => p.id === charlie.id);
    const charlieRevoked = decide(loaded, charlieUpdated, 'cluster:read');
    assert.equal(charlieRevoked.allowed, false);
    assert.equal(charlieRevoked.reason, 'deny_revoked');

    // 6. Sessions
    const sess = await createSession(owner.id, testFile);
    assert.ok(sess.sessionToken.startsWith('vig_sess_'));
    loaded = loadAuthzStore(testFile);
    const resolvedSess = resolvePrincipalBySession(loaded.store, sess.sessionToken);
    assert.equal(resolvedSess.principal.id, owner.id);
    assert.equal(resolvedSess.expired, false);

    // Revoke session
    await revokeSession(sess.sessionToken, testFile);
    loaded = loadAuthzStore(testFile);
    const resolvedRevoked = resolvePrincipalBySession(loaded.store, sess.sessionToken);
    assert.equal(resolvedRevoked.principal, null);

    // 7. Fail-closed on invalid store
    await fs.writeFile(testFile, 'not: [valid: yaml: {{}}', 'utf8');
    invalidateAuthzCache();
    const invalidStore = loadAuthzStore(testFile);
    assert.equal(invalidStore.state, 'invalid');
    const invalidDec = decide(invalidStore, owner, 'cluster:read', {}, { isLoopback: true });
    assert.equal(invalidDec.allowed, false);
    assert.equal(invalidDec.reason, 'deny_invalid_store');


  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});
