import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { execa } from 'execa';
import { load as yamlLoad, loadAll as yamlLoadAll } from 'js-yaml';
import {
  DEFAULT_DEX_CONNECTOR_ID,
  buildDexManifests,
  buildVigilCaBundleConfigMapYaml,
  buildVigilLdapHelmValuesOverride,
  buildVigilSyncCronJobManifests,
  assertNotMassDeactivation,
  assertNotGroupStrip,
  deriveDomainFromBaseDn,
  deriveUserEmail,
  encodeDexSubject,
  reconcileLdapUsersToVigilScim,
  resolvePodReachableLdapTarget,
  resolveVigilBackendServiceName,
  resolveLdapEgressCidrs,
  ldapWideEgressOptedIn
} from '../packages/vigilante_lib/src/engine/vigil-sync.js';
import {
  listLdapGroupMembers,
  listLdapUsersForVigilSync
} from '../packages/vigilante_lib/src/engine/authz-ldap.js';

// Minimal BER encoder/decoder for mock LDAPv3 server in tests
function berLen(len) {
  if (len < 0x80) return Buffer.from([len]);
  const bytes = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
function berEl(tag, val) {
  const b = Buffer.isBuffer(val) ? val : Buffer.from(val);
  return Buffer.concat([Buffer.from([tag]), berLen(b.length), b]);
}
function berInt(n) {
  if (n === 0) return berEl(0x02, Buffer.from([0x00]));
  const bytes = [];
  let v = n;
  while (v > 0) {
    bytes.unshift(v & 0xff);
    v >>>= 8;
  }
  if (bytes[0] & 0x80) bytes.unshift(0x00);
  return berEl(0x02, Buffer.from(bytes));
}
function berEnum(n) {
  return berEl(0x0a, Buffer.from([n]));
}
function berOct(s) {
  return berEl(0x04, Buffer.from(String(s || ''), 'utf8'));
}
function berSeq(parts) {
  return berEl(0x30, Buffer.concat(parts));
}
function berSet(parts) {
  return berEl(0x31, Buffer.concat(parts));
}
function decLen(buf, o) {
  const f = buf[o];
  if (f < 0x80) return { len: f, next: o + 1 };
  const c = f & 0x7f;
  let l = 0;
  for (let i = 0; i < c; i++) l = (l << 8) | buf[o + 1 + i];
  return { len: l, next: o + 1 + c };
}
function decEl(buf, o = 0) {
  const tag = buf[o];
  const { len, next } = decLen(buf, o + 1);
  return { tag, value: buf.subarray(next, next + len), nextOffset: next + len };
}
function decChildren(buf) {
  const out = [];
  let o = 0;
  while (o < buf.length) {
    const el = decEl(buf, o);
    out.push(el);
    o = el.nextOffset;
  }
  return out;
}

function encodeSearchEntryPacket(msgId, dn, attrMap) {
  const partialAttrs = Object.entries(attrMap).map(([type, vals]) =>
    berSeq([berOct(type), berSet(vals.map(v => berOct(v)))])
  );
  const entryOp = berEl(0x64, Buffer.concat([berOct(dn), berSeq(partialAttrs)]));
  return berSeq([berInt(msgId), entryOp]);
}

function encodeResultDone(msgId, appTag, code = 0) {
  const op = berEl(appTag, Buffer.concat([berEnum(code), berOct(''), berOct('')]));
  return berSeq([berInt(msgId), op]);
}

function startMockLdapServer() {
  const groupEntries = [
    {
      dn: 'cn=vigil,ou=groups,dc=axonwall,dc=local',
      attrs: {
        cn: ['vigil'],
        memberUid: ['alice', 'bob', 'carol']
      }
    },
    {
      dn: 'cn=axonwall-admin,ou=groups,dc=axonwall,dc=local',
      attrs: {
        cn: ['axonwall-admin'],
        member: ['uid=alice,ou=users,dc=axonwall,dc=local']
      }
    },
    {
      dn: 'cn=axonwall-operator,ou=groups,dc=axonwall,dc=local',
      attrs: {
        cn: ['axonwall-operator'],
        memberUid: ['bob', 'dave']
      }
    }
  ];

  const userEntries = [
    {
      dn: 'uid=alice,ou=users,dc=axonwall,dc=local',
      attrs: {
        uid: ['alice'],
        cn: ['Alice Admin'],
        mail: ['alice@axonwall.local']
      }
    },
    {
      dn: 'uid=bob,ou=users,dc=axonwall,dc=local',
      attrs: {
        uid: ['bob'],
        cn: ['Bob Operator']
      }
    },
    {
      dn: 'uid=carol,ou=users,dc=axonwall,dc=local',
      attrs: {
        uid: ['carol'],
        cn: ['Carol Locked'],
        mail: ['carol@axonwall.local'],
        pwdAccountLockedTime: ['20260101000000Z']
      }
    },
    {
      dn: 'uid=dave,ou=users,dc=axonwall,dc=local',
      attrs: {
        uid: ['dave'],
        cn: ['Dave Outside'],
        mail: ['dave@axonwall.local']
      }
    }
  ];

  const server = net.createServer(sock => {
    let buf = Buffer.alloc(0);
    sock.on('data', chunk => {
      buf = Buffer.concat([buf, chunk]);
      while (buf.length >= 2) {
        let l;
        try {
          l = decLen(buf, 1);
        } catch {
          return;
        }
        const total = l.next + l.len;
        if (buf.length < total) return;
        const msg = buf.subarray(0, total);
        buf = buf.subarray(total);

        const top = decEl(msg, 0);
        const ch = decChildren(top.value);
        const msgId = ch[0].value.readUIntBE(0, ch[0].value.length);
        const op = ch[1];

        if (op.tag === 0x60) {
          sock.write(encodeResultDone(msgId, 0x61, 0));
        } else if (op.tag === 0x63) {
          const sr = decChildren(op.value);
          const base = sr[0].value.toString('utf8');
          const filter = sr[6];
          let entriesToSend = [];
          if (base.includes('ou=groups')) {
            if (filter.tag === 0xa3) {
              const kv = decChildren(filter.value);
              const val = kv[1].value.toString('utf8');
              entriesToSend = groupEntries.filter(g => g.attrs.cn.includes(val));
            } else {
              entriesToSend = groupEntries;
            }
          } else if (base.includes('ou=users')) {
            entriesToSend = userEntries;
          }
          for (const e of entriesToSend) {
            sock.write(encodeSearchEntryPacket(msgId, e.dn, e.attrs));
          }
          sock.write(encodeResultDone(msgId, 0x65, 0));
        } else if (op.tag === 0x42) {
          sock.end();
        }
      }
    });
  });

  return new Promise(resolve => {
    server.listen(0, '127.0.0.1', () => {
      resolve({ server, port: server.address().port });
    });
  });
}

function startMockScimServer(expectedToken = 'scim-secret-token') {
  const state = {
    seq: 1,
    users: new Map(),
    groups: new Map(),
    lastManagerIds: new Set(),
    mutations: 0
  };

  const server = http.createServer(async (req, res) => {
    if (req.headers.authorization !== `Bearer ${expectedToken}`) {
      res.writeHead(401, { 'Content-Type': 'application/scim+json' });
      res.end(JSON.stringify({ detail: 'Unauthorized' }));
      return;
    }

    const chunks = [];
    for await (const c of req) chunks.push(c);
    const bodyText = Buffer.concat(chunks).toString('utf8');
    const body = bodyText.trim() ? JSON.parse(bodyText) : null;
    const url = new URL(req.url, 'http://127.0.0.1');

    if (req.method === 'GET' && url.pathname === '/scim/v2/Users') {
      // Vigil's GET /Users returns only active users
      const activeUsers = Array.from(state.users.values()).filter(u => u.active);
      res.writeHead(200, { 'Content-Type': 'application/scim+json' });
      res.end(
        JSON.stringify({
          schemas: ['urn:ietf:params:scim:api:messages:2.0:ListResponse'],
          totalResults: activeUsers.length,
          startIndex: 1,
          itemsPerPage: activeUsers.length,
          Resources: activeUsers
        })
      );
      return;
    }

    if (req.method === 'POST' && url.pathname === '/scim/v2/Users') {
      state.mutations++;
      const existing = Array.from(state.users.values()).find(u => u.externalId === body.externalId);
      if (existing) {
        existing.active = true;
        existing.displayName = body.displayName;
        existing.userName = `${body.userName}@axonwall.local`;
        existing.emails = body.emails;
        existing.meta.version = String(Number(existing.meta.version) + 1);
        res.writeHead(200, { 'Content-Type': 'application/scim+json' });
        res.end(JSON.stringify(existing));
        return;
      }
      const id = `user-${state.seq++}`;
      const record = {
        id,
        externalId: body.externalId,
        // Mimic Vigil returning email as userName when local-part matches
        userName: body.emails?.[0]?.value || body.userName,
        displayName: body.displayName,
        name: { formatted: body.displayName },
        emails: body.emails,
        active: true,
        meta: { version: '1' }
      };
      state.users.set(id, record);
      res.writeHead(201, { 'Content-Type': 'application/scim+json' });
      res.end(JSON.stringify(record));
      return;
    }

    if (req.method === 'PATCH' && url.pathname.startsWith('/scim/v2/Users/')) {
      state.mutations++;
      const id = decodeURIComponent(url.pathname.split('/').pop());
      const user = state.users.get(id);
      if (!user) {
        res.writeHead(404);
        res.end('{}');
        return;
      }
      assert.equal(req.headers['if-match'], `"${user.meta.version}"`);
      for (const op of body.Operations || []) {
        if (op.path === 'displayName') {
          user.displayName = op.value;
          user.name = { formatted: op.value };
        } else if (op.path === 'emails') {
          user.emails = op.value;
        } else if (op.path === 'userName') {
          user.userName = op.value;
        } else if (op.path === 'active') {
          user.active = Boolean(op.value);
        }
      }
      user.meta.version = String(Number(user.meta.version) + 1);
      res.writeHead(200, { 'Content-Type': 'application/scim+json' });
      res.end(JSON.stringify(user));
      return;
    }

    if (req.method === 'DELETE' && url.pathname.startsWith('/scim/v2/Users/')) {
      state.mutations++;
      const id = decodeURIComponent(url.pathname.split('/').pop());
      const user = state.users.get(id);
      if (!user) {
        res.writeHead(404);
        res.end('{}');
        return;
      }
      if (state.lastManagerIds.has(id)) {
        res.writeHead(409, { 'Content-Type': 'application/scim+json' });
        res.end(JSON.stringify({ detail: 'Cannot deactivate the last manager', scimType: 'last_manager' }));
        return;
      }
      user.active = false;
      user.meta.version = String(Number(user.meta.version) + 1);
      res.writeHead(204);
      res.end();
      return;
    }

    if (req.method === 'GET' && url.pathname === '/scim/v2/Groups') {
      const groups = Array.from(state.groups.values());
      res.writeHead(200, { 'Content-Type': 'application/scim+json' });
      res.end(
        JSON.stringify({
          schemas: ['urn:ietf:params:scim:api:messages:2.0:ListResponse'],
          totalResults: groups.length,
          startIndex: 1,
          itemsPerPage: groups.length,
          Resources: groups
        })
      );
      return;
    }

    if (req.method === 'POST' && url.pathname === '/scim/v2/Groups') {
      state.mutations++;
      const id = `group-${state.seq++}`;
      const record = {
        id,
        externalId: body.externalId,
        displayName: body.displayName,
        members: body.members || [],
        meta: { version: '1' }
      };
      state.groups.set(id, record);
      res.writeHead(201, { 'Content-Type': 'application/scim+json' });
      res.end(JSON.stringify(record));
      return;
    }

    if (req.method === 'PATCH' && url.pathname.startsWith('/scim/v2/Groups/')) {
      state.mutations++;
      const id = decodeURIComponent(url.pathname.split('/').pop());
      const grp = state.groups.get(id);
      assert.ok(grp);
      assert.equal(req.headers['if-match'], `"${grp.meta.version}"`);
      for (const op of body.Operations || []) {
        if (op.path === 'members') grp.members = op.value;
        if (op.path === 'displayName') grp.displayName = op.value;
      }
      grp.meta.version = String(Number(grp.meta.version) + 1);
      res.writeHead(200, { 'Content-Type': 'application/scim+json' });
      res.end(JSON.stringify(grp));
      return;
    }

    res.writeHead(404);
    res.end('{}');
  });

  return new Promise(resolve => {
    server.listen(0, '127.0.0.1', () => {
      resolve({ server, state, baseUrl: `http://127.0.0.1:${server.address().port}/scim/v2` });
    });
  });
}

async function runTests() {
  console.log('Running Vigil <-> OpenLDAP Integration Tests...');

  // Test 1: Dex protobuf subject encoding (parity with Go EncodeDexSubject)
  {
    const wantBuf = Buffer.concat([
      Buffer.from([0x0a, 5]),
      Buffer.from('alice', 'utf8'),
      Buffer.from([0x12, 13]),
      Buffer.from('axonwall-ldap', 'utf8')
    ]);
    const got = encodeDexSubject('alice', DEFAULT_DEX_CONNECTOR_ID);
    assert.equal(got, wantBuf.toString('base64url'));
    assert.ok(!got.includes('='));

    // Multi-byte varint length (>127 UTF-8 bytes)
    const longUser = 'ü'.repeat(70); // 140 bytes
    const raw = Buffer.from(encodeDexSubject(longUser, 'axonwall-ldap'), 'base64url');
    assert.equal(raw.length, 1 + 2 + Buffer.byteLength(longUser, 'utf8') + 1 + 1 + 'axonwall-ldap'.length);
  }

  // Test 2: Domain/Email/Service Name/Pod Target helpers
  {
    assert.equal(deriveDomainFromBaseDn('dc=soc,dc=corp,dc=local'), 'soc.corp.local');
    assert.equal(deriveDomainFromBaseDn(''), 'axonwall.local');
    assert.equal(deriveUserEmail('alice', '', 'dc=axonwall,dc=local'), 'alice@axonwall.local');
    assert.equal(deriveUserEmail('alice', 'alice@example.org', 'dc=axonwall,dc=local'), 'alice@example.org');
    assert.equal(deriveUserEmail('alice', 'bad\n@example.org', 'dc=axonwall,dc=local'), 'alice@axonwall.local');

    assert.equal(resolveVigilBackendServiceName('vigil'), 'vigil-backend');
    assert.equal(resolveVigilBackendServiceName('vigil-local'), 'vigil-local-backend');
    assert.equal(resolveVigilBackendServiceName('tenant-a-vigil'), 'tenant-a-vigil-backend');
    assert.equal(resolveVigilBackendServiceName('custom'), 'custom-vigil-backend');

    const k3dTarget = resolvePodReachableLdapTarget({ uri: 'ldap://127.0.0.1:389' }, 'k3d');
    assert.equal(k3dTarget.host, 'host.k3d.internal');
    assert.equal(k3dTarget.useTls, false);

    const explicitPod = resolvePodReachableLdapTarget({ uri: 'ldap://127.0.0.1:389', podUri: 'ldaps://ldap.internal:636' }, 'k3s');
    assert.equal(explicitPod.host, 'ldap.internal');
    assert.equal(explicitPod.port, 636);
    assert.equal(explicitPod.useTls, true);
  }

  // Test 3: Mock LDAP server group & user listing
  const ldapMock = await startMockLdapServer();
  try {
    const overrides = {
      enabled: true,
      uri: `ldap://127.0.0.1:${ldapMock.port}`,
      baseDN: 'dc=axonwall,dc=local',
      bindDN: 'cn=vigilante,ou=services,dc=axonwall,dc=local',
      bindPassword: 'test-bind-password',
      userSearchBase: 'ou=users,dc=axonwall,dc=local',
      groupSearchBase: 'ou=groups,dc=axonwall,dc=local'
    };

    const vigilGroupRes = await listLdapGroupMembers('vigil', overrides);
    assert.equal(vigilGroupRes.ok, true);
    assert.equal(vigilGroupRes.found, true);
    assert.deepEqual(vigilGroupRes.members, ['alice', 'bob', 'carol']);

    const syncEnum = await listLdapUsersForVigilSync(overrides);
    assert.equal(syncEnum.ok, true);
    assert.equal(syncEnum.vigilGroup, 'vigil');
    assert.equal(syncEnum.users.length, 4);
    assert.deepEqual(syncEnum.vigilMembers, ['alice', 'bob', 'carol']);
    const carol = syncEnum.users.find(u => u.username === 'carol');
    const dave = syncEnum.users.find(u => u.username === 'dave');
    assert.equal(carol.locked, true);
    assert.equal(carol.inVigilGroup, true);
    assert.equal(dave.inVigilGroup, false);
    assert.ok(syncEnum.groups['axonwall-admin'].includes('alice'));
  } finally {
    await new Promise(r => ldapMock.server.close(r));
  }

  // Test 4: Mock SCIM 2.0 full lifecycle + dryRun + reactivation + 409 warning
  const scimMock = await startMockScimServer('scim-secret-token');
  try {
    const baseUsers = [
      { username: 'alice', displayName: 'Alice Admin', email: 'alice@axonwall.local', locked: false, groups: ['vigil', 'axonwall-admin'], inVigilGroup: true },
      { username: 'bob', displayName: 'Bob Operator', email: '', locked: false, groups: ['vigil', 'axonwall-operator'], inVigilGroup: true },
      { username: 'carol', displayName: 'Carol Locked', email: 'carol@axonwall.local', locked: true, groups: ['vigil'], inVigilGroup: true },
      { username: 'dave', displayName: 'Dave Outside', email: 'dave@axonwall.local', locked: false, groups: ['axonwall-readonly'], inVigilGroup: false }
    ];
    const baseGroups = {
      vigil: ['alice', 'bob', 'carol'],
      'axonwall-admin': ['alice'],
      'axonwall-operator': ['bob']
    };

    // Pass 1: Initial create (alice + bob, excluding locked carol and non-vigil dave)
    const pass1 = await reconcileLdapUsersToVigilScim({
      scimBaseUrl: scimMock.baseUrl,
      scimToken: 'scim-secret-token',
      baseDN: 'dc=axonwall,dc=local',
      ldapUsers: baseUsers,
      ldapGroups: baseGroups
    });
    assert.equal(pass1.desiredUsers, 2);
    assert.equal(pass1.created, 2);
    assert.equal(pass1.groupsSynced, 3);

    // Pass 2: Idempotent re-run even when server returns userName='alice@axonwall.local'
    const mutBeforePass2 = scimMock.state.mutations;
    const pass2 = await reconcileLdapUsersToVigilScim({
      scimBaseUrl: scimMock.baseUrl,
      scimToken: 'scim-secret-token',
      baseDN: 'dc=axonwall,dc=local',
      ldapUsers: baseUsers,
      ldapGroups: baseGroups
    });
    assert.equal(pass2.created, 0);
    assert.equal(pass2.updated, 0);
    assert.equal(pass2.deactivated, 0);
    assert.equal(scimMock.state.mutations, mutBeforePass2);

    // Pass 3: dryRun performs zero mutations when changes exist
    const nextUsers = [
      { username: 'alice', displayName: 'Alice Updated', email: 'alice@axonwall.local', locked: false, groups: ['vigil', 'axonwall-admin'], inVigilGroup: true },
      { username: 'dave', displayName: 'Dave Outside', email: 'dave@axonwall.local', locked: false, groups: ['vigil', 'axonwall-readonly'], inVigilGroup: true }
    ];
    const nextGroups = {
      vigil: ['alice', 'dave'],
      'axonwall-admin': ['alice'],
      'axonwall-readonly': ['dave']
    };
    const dryRes = await reconcileLdapUsersToVigilScim({
      scimBaseUrl: scimMock.baseUrl,
      scimToken: 'scim-secret-token',
      baseDN: 'dc=axonwall,dc=local',
      ldapUsers: nextUsers,
      ldapGroups: nextGroups,
      dryRun: true
    });
    assert.equal(dryRes.dryRun, true);
    assert.equal(dryRes.created, 1);
    assert.equal(dryRes.updated, 1);
    assert.equal(dryRes.deactivated, 1);
    assert.equal(scimMock.state.mutations, mutBeforePass2);

    // Pass 4: Apply real sync (create dave, update alice, deactivate bob).
    // Deactivating 1 of 2 is exactly 50%, which FG-11 refuses unless
    // the removal is deliberate -- this fixture pass is one.
    const applyRes = await reconcileLdapUsersToVigilScim({
      scimBaseUrl: scimMock.baseUrl,
      scimToken: 'scim-secret-token',
      baseDN: 'dc=axonwall,dc=local',
      ldapUsers: nextUsers,
      ldapGroups: nextGroups,
      forceMassDeactivation: true
    });
    assert.equal(applyRes.created, 1);
    assert.equal(applyRes.updated, 1);
    assert.equal(applyRes.deactivated, 1);

    // Pass 5: Re-add bob -> POST /Users reactivates returning HTTP 200
    const reactivateRes = await reconcileLdapUsersToVigilScim({
      scimBaseUrl: scimMock.baseUrl,
      scimToken: 'scim-secret-token',
      baseDN: 'dc=axonwall,dc=local',
      ldapUsers: [...nextUsers, baseUsers[1]],
      ldapGroups: { ...nextGroups, vigil: ['alice', 'bob', 'dave'], 'axonwall-operator': ['bob'] }
    });
    assert.equal(reactivateRes.reactivated, 1);
    assert.equal(reactivateRes.created, 0);

    // Pass 6: Last-manager 409 guard emits warning without failing sync
    const aliceRecord = Array.from(scimMock.state.users.values()).find(u => u.externalId === encodeDexSubject('alice'));
    scimMock.state.lastManagerIds.add(aliceRecord.id);
    // Same FG-11 note as Pass 4: removing 2 of 3 here is deliberate.
    const guardRes = await reconcileLdapUsersToVigilScim({
      scimBaseUrl: scimMock.baseUrl,
      scimToken: 'scim-secret-token',
      baseDN: 'dc=axonwall,dc=local',
      ldapUsers: [nextUsers[1]],
      ldapGroups: { vigil: ['dave'], 'axonwall-readonly': ['dave'] },
      forceMassDeactivation: true
    });
    assert.ok(guardRes.warnings.some(w => w.includes('409')));
  } finally {
    await new Promise(r => scimMock.server.close(r));
  }

  // Test 5: Manifest & Helm values generation + CronJob syntax check
  {
    const helmOverride = buildVigilLdapHelmValuesOverride({ ingressHost: 'vigil.soc.local' });
    assert.equal(helmOverride.caBundle.existingConfigMap, 'vigil-ca-bundle');
    assert.equal(helmOverride.backend.extraEnv.find(e => e.name === 'VIGIL_FRONTEND_URL').value, 'https://vigil.soc.local');
    assert.equal(helmOverride.backend.extraEnv.find(e => e.name === 'VIGIL_SSO_CLIENT_SECRET').valueFrom.secretKeyRef.name, 'vigil-dex-client');

    const caYaml = buildVigilCaBundleConfigMapYaml({ namespace: 'vigil-soc', caBundlePem: '---CERT---' });
    assert.equal(yamlLoad(caYaml).data['ca.crt'], '---CERT---');

    const dexYaml = buildDexManifests({
      namespace: 'vigil-soc',
      ingressHost: 'vigil.soc.local',
      tlsSecretName: 'vigil-soc-tls',
      ldapCfg: {
        baseDN: 'dc=soc,dc=local',
        bindDN: 'cn=vigilante,ou=services,dc=soc,dc=local',
        bindPassword: 'super-secret-ldap-bind-pw',
        userSearchBase: 'ou=users,dc=soc,dc=local',
        groupSearchBase: 'ou=groups,dc=soc,dc=local',
        tlsRejectUnauthorized: true
      },
      podLdapTarget: { host: 'host.k3d.internal', port: 636, useTls: true },
      clientSecret: 'super-secret-oidc-client-pw',
      // AB-18: hostname target + explicitly narrowed egress. Without
      // ldapEgressCidrs (or the wide-egress opt-in) this now throws.
      ldapEgressCidrs: ['172.17.0.1/32']
    });

    const dexDocs = yamlLoadAll(dexYaml);
    assert.equal(dexDocs.length, 6);
    const dexConfigDoc = dexDocs.find(d => d.kind === 'ConfigMap');
    assert.ok(!dexConfigDoc.data['config.yaml'].includes('super-secret-ldap-bind-pw'));
    assert.ok(!dexConfigDoc.data['config.yaml'].includes('super-secret-oidc-client-pw'));

    // AB-18: Dex NetPol ingress only from ingress-controller pods;
    // LDAP egress narrowed to the provided /32, never 0.0.0.0/0.
    const dexNetPol = dexDocs.find(d => d.kind === 'NetworkPolicy');
    const dexIngressFrom = dexNetPol.spec.ingress[0].from[0];
    assert.equal(dexIngressFrom.namespaceSelector.matchLabels['kubernetes.io/metadata.name'], 'kube-system');
    assert.equal(dexIngressFrom.podSelector.matchLabels['app.kubernetes.io/name'], 'traefik');
    const dexEgressCidrs = dexNetPol.spec.egress.flatMap(r => (r.to || []).map(t => t.ipBlock?.cidr).filter(Boolean));
    assert.deepEqual(dexEgressCidrs, ['172.17.0.1/32']);
    const parsedDexConfig = yamlLoad(dexConfigDoc.data['config.yaml']);
    assert.equal(parsedDexConfig.issuer, 'https://vigil.soc.local/dex');
    assert.equal(parsedDexConfig.staticClients[0].secretEnv, 'DEX_VIGIL_CLIENT_SECRET');
    assert.equal(parsedDexConfig.connectors[0].id, 'axonwall-ldap');
    assert.equal(parsedDexConfig.connectors[0].config.userSearch.idAttr, 'uid');
    assert.equal(parsedDexConfig.connectors[0].config.userSearch.emailAttr, 'mail');

    const cronYaml = buildVigilSyncCronJobManifests({
      namespace: 'vigil-soc',
      backendServiceName: 'vigil-backend',
      ldapCfg: {
        baseDN: 'dc=soc,dc=local',
        bindDN: 'cn=vigilante,ou=services,dc=soc,dc=local',
        bindPassword: 'bind-pw-hidden'
      },
      podLdapTarget: { uri: 'ldap://host.k3d.internal:389', host: 'host.k3d.internal', port: 389 },
      scimToken: 'scim-tok-hidden',
      ldapEgressCidrs: ['172.17.0.1/32']
    });
    const cronDocs = yamlLoadAll(cronYaml);
    assert.equal(cronDocs.length, 4);
    const cronNetPol = cronDocs.find(d => d.kind === 'NetworkPolicy');
    const cronEgressCidrs = cronNetPol.spec.egress.flatMap(r => (r.to || []).map(t => t.ipBlock?.cidr).filter(Boolean));
    assert.deepEqual(cronEgressCidrs, ['172.17.0.1/32']);
    const cronConfigMap = cronDocs.find(d => d.kind === 'ConfigMap');
    const cronJob = cronDocs.find(d => d.kind === 'CronJob');
    assert.equal(cronJob.spec.schedule, '*/2 * * * *');
    assert.ok(!cronConfigMap.data['sync.mjs'].includes('scim-tok-hidden'));
    assert.ok(!cronConfigMap.data['sync.mjs'].includes('bind-pw-hidden'));

    // Verify embedded sync.mjs passes Node syntax validation
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vigil-cron-syntax-'));
    try {
      const scriptPath = path.join(tmpDir, 'sync.mjs');
      await fs.writeFile(scriptPath, cronConfigMap.data['sync.mjs']);
      await execa('node', ['--check', scriptPath]);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  }

    // FG-11 guards: no >=4 floor, exactly-50% refused, group strip,
  // desired-set shrink ratchet.
  assert.throws(() => assertNotMassDeactivation({ desiredCount: 1, existingActiveManaged: 3, toDeactivateCount: 2 }), />=50%/);
  assert.throws(() => assertNotMassDeactivation({ desiredCount: 2, existingActiveManaged: 4, toDeactivateCount: 2 }), />=50%/);
  assert.doesNotThrow(() => assertNotMassDeactivation({ desiredCount: 3, existingActiveManaged: 4, toDeactivateCount: 1 }));
  assert.throws(() => assertNotMassDeactivation({ desiredCount: 40, existingActiveManaged: 41, toDeactivateCount: 1, previousDesiredCount: 100 }), /shrank/);
  assert.throws(() => assertNotGroupStrip({ groupCn: 'vigil-admins', currentCount: 100, desiredCount: 1 }), />=50% strip/);
  assert.doesNotThrow(() => assertNotGroupStrip({ groupCn: 'vigil-admins', currentCount: 100, desiredCount: 99 }));
  console.log('✔ FG-11 guard tests passed.');

  // AB-18: LDAP egress fails closed. An unresolvable hostname target
  // must refuse wide (0.0.0.0/0) egress by default in BOTH manifest
  // builders; the explicit opt-in preserves the old behaviour; IP
  // targets and provided CIDRs are unchanged.
  {
    const dexBase = {
      namespace: 'vigil-soc',
      ingressHost: 'vigil.soc.local',
      tlsSecretName: 'vigil-soc-tls',
      ldapCfg: { baseDN: 'dc=soc,dc=local' },
      clientSecret: 'oidc-client-pw'
    };
    const cronBase = {
      namespace: 'vigil-soc',
      backendServiceName: 'vigil-backend',
      ldapCfg: { baseDN: 'dc=soc,dc=local' },
      scimToken: 'scim-tok'
    };
    const hostnameTarget = { uri: 'ldap://ldap.corp.internal:389', host: 'ldap.corp.internal', port: 389 };
    const egressCidrsOf = (yaml) => yamlLoadAll(yaml)
      .find(d => d.kind === 'NetworkPolicy').spec.egress
      .flatMap(r => (r.to || []).map(t => t.ipBlock?.cidr).filter(Boolean));

    // Default: refuse, naming the host and the remedy.
    assert.throws(
      () => buildDexManifests({ ...dexBase, podLdapTarget: hostnameTarget }),
      /Refusing to emit 0\.0\.0\.0\/0 LDAP egress.*ldap\.corp\.internal.*allowWideLdapEgress/s);
    assert.throws(
      () => buildVigilSyncCronJobManifests({ ...cronBase, podLdapTarget: hostnameTarget }),
      /Refusing to emit 0\.0\.0\.0\/0 LDAP egress.*ldap\.corp\.internal/s);
    // Empty CIDR list is "no narrowing", not an empty `to` rule.
    assert.throws(
      () => buildDexManifests({ ...dexBase, podLdapTarget: hostnameTarget, ldapEgressCidrs: [] }),
      /Refusing to emit 0\.0\.0\.0\/0 LDAP egress/);
    // Missing host entirely also refuses (no silent wide egress).
    assert.throws(
      () => buildVigilSyncCronJobManifests({ ...cronBase, podLdapTarget: { uri: 'ldap://x:389' } }),
      /Refusing to emit 0\.0\.0\.0\/0 LDAP egress/);

    // Opt-in: old wide behaviour preserved.
    assert.deepEqual(
      egressCidrsOf(buildDexManifests({ ...dexBase, podLdapTarget: hostnameTarget, allowWideLdapEgress: true })),
      ['0.0.0.0/0']);
    assert.deepEqual(
      egressCidrsOf(buildVigilSyncCronJobManifests({ ...cronBase, podLdapTarget: hostnameTarget, allowWideLdapEgress: true })),
      ['0.0.0.0/0']);

    // Resolvable/IP targets unchanged: /32 and /128 without opt-in.
    assert.deepEqual(
      egressCidrsOf(buildDexManifests({ ...dexBase, podLdapTarget: { host: '10.11.0.5', port: 389 } })),
      ['10.11.0.5/32']);
    assert.deepEqual(
      egressCidrsOf(buildDexManifests({ ...dexBase, podLdapTarget: { host: 'fd00::5', port: 389 } })),
      ['fd00::5/128']);

    // resolveLdapEgressCidrs: IP short-circuit, injected DNS success,
    // failure and empty results all narrow-or-null (never wide).
    assert.deepEqual(await resolveLdapEgressCidrs({ host: '10.11.0.5' }), ['10.11.0.5/32']);
    assert.deepEqual(
      await resolveLdapEgressCidrs({ host: 'ldap.corp.internal' },
        { dnsLookup: async () => [{ address: '10.11.0.9', family: 4 }, { address: 'fd00::9', family: 6 }] }),
      ['10.11.0.9/32', 'fd00::9/128']);
    assert.equal(
      await resolveLdapEgressCidrs({ host: 'ldap.corp.internal' },
        { dnsLookup: async () => { const e = new Error('nope'); e.code = 'ENOTFOUND'; throw e; } }),
      null);
    assert.equal(
      await resolveLdapEgressCidrs({ host: 'ldap.corp.internal' }, { dnsLookup: async () => [] }),
      null);
    assert.equal(await resolveLdapEgressCidrs({ host: '' }), null);

    // Opt-in resolution: option or env, nothing else.
    const prevEnv = process.env.VIGILANTE_LDAP_ALLOW_WIDE_EGRESS;
    try {
      delete process.env.VIGILANTE_LDAP_ALLOW_WIDE_EGRESS;
      assert.equal(ldapWideEgressOptedIn(false), false);
      assert.equal(ldapWideEgressOptedIn(undefined), false);
      assert.equal(ldapWideEgressOptedIn(true), true);
      process.env.VIGILANTE_LDAP_ALLOW_WIDE_EGRESS = '1';
      assert.equal(ldapWideEgressOptedIn(false), true);
      process.env.VIGILANTE_LDAP_ALLOW_WIDE_EGRESS = 'yes';
      assert.equal(ldapWideEgressOptedIn(false), false);
    } finally {
      if (prevEnv === undefined) delete process.env.VIGILANTE_LDAP_ALLOW_WIDE_EGRESS;
      else process.env.VIGILANTE_LDAP_ALLOW_WIDE_EGRESS = prevEnv;
    }
    console.log('✔ AB-18 LDAP egress fail-closed tests passed.');
  }

console.log('ALL Vigil <-> OpenLDAP Integration Tests PASSED!');
}

runTests().catch(err => {
  console.error(err);
  process.exit(1);
});
