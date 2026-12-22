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
  AuthzInvariantError,
  BOOTSTRAP_STATUS_PERMISSION,
  buildAbilityFor,
  resolvePrincipalByNameAndPassword,
  syncLdapPrincipal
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
    // AB-20: materializing into an EMPTY store is refused (it pre-empted
    // init); a real owner must exist first.
    await assert.rejects(() => ensureBootstrapOwnerPrincipal(testFile), /empty authz store/);
    await initOwner({ name: 'Real Owner' }, testFile);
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
    // AB-20: bootstrap-owner does not count as the last active owner.
    const realOwner = loaded.store.principals.find(p => p.id !== 'bootstrap-owner');
    assert.throws(
      () => assertNotLastOwner(loaded.store, realOwner.id, 'disable principal'),
      /last active owner/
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
    // AB-10: an unnamed secret never runs scrypt; password login is
    // named-principal only, async.
    assert.equal(
      resolvePrincipalByToken(loaded.store, 'correctHorseBatteryStaple1'),
      null,
      'password does not resolve as a bearer token'
    );
    const byPassword = await resolvePrincipalByNameAndPassword(
      loaded.store,
      'Pw User',
      'correctHorseBatteryStaple1'
    );
    assert.equal(byPassword?.id, pwRes.principal.id, 'named scrypt password resolves');
    assert.equal(
      await resolvePrincipalByNameAndPassword(loaded.store, 'Pw User', 'wrongPassword123!'),
      null
    );
    assert.equal(
      await resolvePrincipalByNameAndPassword(loaded.store, 'Nobody', 'correctHorseBatteryStaple1'),
      null
    );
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

    // AB-4: empty-store loopback allows ONLY bootstrap status.
    const localDecision = decide(initial, null, BOOTSTRAP_STATUS_PERMISSION, {}, { isLoopback: true, source: 'loopback' });
    assert.equal(localDecision.allowed, true);
    assert.equal(localDecision.reason, 'allow_local_board');
    for (const perm of PERMISSIONS) {
      const d = decide(initial, null, perm, {}, { isLoopback: true, source: 'loopback' });
      assert.equal(d.allowed, false, `empty-store loopback must not allow ${perm}`);
      assert.equal(d.reason, 'deny_bootstrap_only');
    }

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


// ---------------------------------------------------------------------------
// B1 authz core fixes (2026-12-21 hunt AB-4..AB-11, AB-19..AB-22, NEW-1/2)
// ---------------------------------------------------------------------------

async function withTempStore(fn) {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-authz-b1-'));
  const testFile = path.join(tmpDir, 'authz.yaml');
  try {
    return await fn(testFile);
  } finally {
    invalidateAuthzCache();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
}

test('AB-5 decide() evaluates the store record, not the caller object', async () => {
  await withTempStore(async (testFile) => {
    await initOwner({ name: 'Owner' }, testFile);
    const victim = await addPrincipal({ name: 'Victim', role: 'viewer' }, testFile);
    await updatePrincipal(victim.principal.id, { disabled: true, revocations: ['cluster:read'] }, testFile);
    const loaded = loadAuthzStore(testFile);
    // Forged caller object claiming owner, enabled, no revocations.
    const forged = { id: victim.principal.id, role: 'owner', disabled: false, grants: [], revocations: [] };
    const d = decide(loaded, forged, 'users:manage_permissions');
    assert.equal(d.allowed, false);
    assert.equal(d.reason, 'deny_disabled_principal');
  });
});

test('AB-6 failed mutation does not leak into the cache; external edit is seen', async () => {
  await withTempStore(async (testFile) => {
    await initOwner({ name: 'Owner' }, testFile);
    const bob = await addPrincipal({ name: 'Bob', role: 'viewer' }, testFile);
    // Invalid role fails validation at save; the escalation must not stick.
    await assert.rejects(() => updatePrincipal(bob.principal.id, { role: 'superuser' }, testFile));
    let loaded = loadAuthzStore(testFile);
    assert.equal(loaded.store.principals.find(p => p.id === bob.principal.id).role, 'viewer');
    // Mutating a loaded store directly must not affect later loads.
    loaded.store.principals.find(p => p.id === bob.principal.id).role = 'owner';
    loaded = loadAuthzStore(testFile);
    assert.equal(loaded.store.principals.find(p => p.id === bob.principal.id).role, 'viewer');
  });
});

test('AB-7 LDAP never adopts by name; auto-provision opt-in viewer; role sync opt-in', async () => {
  await withTempStore(async (testFile) => {
    await initOwner({ name: 'Owner' }, testFile);
    const local = await addPrincipal({ name: 'alice', role: 'admin' }, testFile);
    const ldapAlice = { ok: true, username: 'alice', displayName: 'Alice', role: 'viewer', groups: [] };
    // No explicit ldapUid link + no auto-provision -> no principal, local untouched.
    assert.equal(await syncLdapPrincipal(ldapAlice, {}, testFile), null);
    let loaded = loadAuthzStore(testFile);
    const localAfter = loaded.store.principals.find(p => p.id === local.principal.id);
    assert.equal(localAfter.role, 'admin');
    assert.equal(localAfter.ldapUid, undefined);
    // Auto-provision creates a SEPARATE viewer principal.
    const provisioned = await syncLdapPrincipal(
      { ok: true, username: 'alice', displayName: 'Alice', role: 'admin', groups: ['admins'] },
      { autoProvision: true },
      testFile
    );
    assert.notEqual(provisioned.id, local.principal.id);
    assert.equal(provisioned.role, 'viewer', 'provisioned as viewer regardless of group mapping');
    // Linked principal without ldapManagedRole keeps local role.
    const again = await syncLdapPrincipal(
      { ok: true, username: 'alice', role: 'admin', groups: ['admins'] },
      { autoProvision: true },
      testFile
    );
    assert.equal(again.role, 'viewer');
    // Owner opts into managed role -> mapping applies.
    await updatePrincipal(provisioned.id, { ldapManagedRole: true }, testFile);
    const managed = await syncLdapPrincipal(
      { ok: true, username: 'alice', role: 'operator', groups: [] },
      {},
      testFile
    );
    assert.equal(managed.role, 'operator');
  });
});

test('AB-8 bootstrap token attempt cap, short env/custom refusal, logged-flag reset', async () => {
  const prevEnv = process.env.VIGILANTE_BOOTSTRAP_TOKEN;
  delete process.env.VIGILANTE_BOOTSTRAP_TOKEN;
  try {
    consumeBootstrapToken();
    const first = getBootstrapToken();
    assert.ok(first.token);
    for (let i = 0; i < 5; i++) assert.equal(verifyBootstrapToken('wrong-guess'), false);
    // Locked out: even the correct token is refused, nothing new minted.
    assert.equal(verifyBootstrapToken(first.token), false);
    assert.equal(getBootstrapToken().token, null);
    consumeBootstrapToken();
    // Short env token refused.
    process.env.VIGILANTE_BOOTSTRAP_TOKEN = 'short';
    assert.equal(getBootstrapToken().token, null);
    assert.equal(verifyBootstrapToken('short'), false);
    delete process.env.VIGILANTE_BOOTSTRAP_TOKEN;
    // Short custom owner token refused.
    await withTempStore(async (testFile) => {
      await assert.rejects(() => initOwner({ name: 'O', token: 'short' }, testFile), /at least 16/);
    });
  } finally {
    if (prevEnv === undefined) delete process.env.VIGILANTE_BOOTSTRAP_TOKEN;
    else process.env.VIGILANTE_BOOTSTRAP_TOKEN = prevEnv;
    consumeBootstrapToken();
  }
});

test('AB-9 disable/role/identity-link changes revoke sessions', async () => {
  await withTempStore(async (testFile) => {
    await initOwner({ name: 'Owner' }, testFile);
    const bob = await addPrincipal({ name: 'Bob', role: 'viewer' }, testFile);
    const sess = await createSession(bob.principal.id, testFile);
    assert.ok(resolvePrincipalBySession(loadAuthzStore(testFile).store, sess.sessionToken).principal);
    await updatePrincipal(bob.principal.id, { role: 'operator' }, testFile);
    assert.equal(
      resolvePrincipalBySession(loadAuthzStore(testFile).store, sess.sessionToken).principal,
      null,
      'role change revokes sessions'
    );
    const sess2 = await createSession(bob.principal.id, testFile);
    await updatePrincipal(bob.principal.id, { oidcSubject: 'sub-123' }, testFile);
    assert.equal(
      resolvePrincipalBySession(loadAuthzStore(testFile).store, sess2.sessionToken).principal,
      null,
      'identity-link change revokes sessions'
    );
    const sess3 = await createSession(bob.principal.id, testFile);
    await updatePrincipal(bob.principal.id, { disabled: true }, testFile);
    await updatePrincipal(bob.principal.id, { disabled: false }, testFile);
    assert.equal(
      resolvePrincipalBySession(loadAuthzStore(testFile).store, sess3.sessionToken).principal,
      null,
      'pre-disable session does not resurrect on re-enable'
    );
  });
});

test('AB-11 grant order: later matching grant wins; unscoped grant reachable; ability matches decide', async () => {
  await withTempStore(async (testFile) => {
    await initOwner({ name: 'Owner' }, testFile);
    const carol = await addPrincipal({
      name: 'Carol',
      role: 'viewer',
      grants: [
        // Context-mismatching scoped grant first (old code denied here).
        { permission: 'modules:deploy', scope: { moduleId: 'wazuh' }, context: { source: 'loopback' } },
        { permission: 'modules:deploy', scope: { moduleId: 'wazuh' } }
      ]
    }, testFile);
    const loaded = loadAuthzStore(testFile);
    const carolRec = loaded.store.principals.find(p => p.id === carol.principal.id);
    const d = decide(loaded, carolRec, 'modules:deploy', { moduleId: 'wazuh' }, { source: 'any' });
    assert.equal(d.allowed, true, 'second matching grant allows');
    // Out of scope still denies.
    assert.equal(decide(loaded, carolRec, 'modules:deploy', { moduleId: 'other' }).allowed, false);
    // buildAbilityFor: revoked owner permission must not appear.
    const ownerRec = loaded.store.principals.find(p => p.role === 'owner');
    const ability = buildAbilityFor({ ...ownerRec, revocations: ['cluster:write'] });
    assert.equal(ability.can('write', 'Cluster'), false);
    assert.equal(ability.can('read', 'Cluster'), true);
    // Context-bearing grant omitted from ability (never overstates).
    const ctxAbility = buildAbilityFor({
      role: 'viewer', disabled: false, revocations: [],
      grants: [{ permission: 'modules:deploy', context: { source: 'loopback' } }]
    });
    assert.equal(ctxAbility.can('deploy', 'Module'), false);
  });
});

test('AB-21 oidcSubject/ldapUid uniqueness on add and update', async () => {
  await withTempStore(async (testFile) => {
    await initOwner({ name: 'Owner' }, testFile);
    await addPrincipal({ name: 'A', oidcSubject: 'sub-1', ldapUid: 'alice' }, testFile);
    await assert.rejects(
      () => addPrincipal({ name: 'B', oidcSubject: 'sub-1' }, testFile),
      /oidcSubject is already linked/
    );
    await assert.rejects(
      () => addPrincipal({ name: 'C', ldapUid: 'ALICE' }, testFile),
      /ldapUid is already linked/
    );
    const d = await addPrincipal({ name: 'D' }, testFile);
    await assert.rejects(
      () => updatePrincipal(d.principal.id, { oidcSubject: 'sub-1' }, testFile),
      /oidcSubject is already linked/
    );
  });
});

test('NEW-1 session renewal chain carries authAt and absolute cap refuses', async () => {
  await withTempStore(async (testFile) => {
    await initOwner({ name: 'Owner' }, testFile);
    const bob = await addPrincipal({ name: 'Bob', role: 'viewer' }, testFile);
    const sess = await createSession(bob.principal.id, testFile);
    const resolved = resolvePrincipalBySession(loadAuthzStore(testFile).store, sess.sessionToken);
    assert.equal(resolved.session.renewals, 0);
    assert.ok(resolved.session.authAt);
    const renewed = await createSession(bob.principal.id, testFile, {
      authAt: resolved.session.authAt,
      renewals: 1
    });
    const resolved2 = resolvePrincipalBySession(loadAuthzStore(testFile).store, renewed.sessionToken);
    assert.equal(resolved2.session.renewals, 1);
    assert.equal(resolved2.session.authAt, resolved.session.authAt);
    // authAt beyond the absolute window cannot mint a session.
    await assert.rejects(
      () => createSession(bob.principal.id, testFile, {
        authAt: new Date(Date.now() - 25 * 60 * 60 * 1000).toISOString(),
        renewals: 3
      }),
      /absolute lifetime/
    );
  });
});
