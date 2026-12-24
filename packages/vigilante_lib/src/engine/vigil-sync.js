import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';
import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execa } from 'execa';
import { dump as yamlDump } from 'js-yaml';
import { getVigilanteConfigDir } from './config.js';
import {
  ensureNamespace,
  getClusterContextArgs,
  getKubeExecutionEnv,
  safeKubectlApply
} from './k8s.js';
import {
  DEFAULT_VIGIL_GROUP,
  listLdapUsersForVigilSync,
  parseLdapDnFirstRdn,
  parseLdapTarget,
  resolveVigilanteLdapConfig
} from './authz-ldap.js';

export const DEFAULT_DEX_CONNECTOR_ID = 'axonwall-ldap';
export const DEFAULT_DEX_CLIENT_ID = 'vigil-soc';
export const DEFAULT_DEX_IMAGE = 'ghcr.io/dexidp/dex:v2.41.1';
// R44 (#74): pinned within the 22 line to the exact tag 22-alpine
// resolved to on 2026-12-14 (sha256:2dcba0c1...).
export const DEFAULT_SYNC_CRON_IMAGE = 'node:22.24.0-alpine';
export const DEFAULT_AXONWALL_SCIM_CONFIG_PATH = '/var/lib/axonwall/vigilante/vigil-scim.json';

export const SCIM_SCHEMA_USER = 'urn:ietf:params:scim:schemas:core:2.0:User';
export const SCIM_SCHEMA_GROUP = 'urn:ietf:params:scim:schemas:core:2.0:Group';
export const SCIM_SCHEMA_PATCH_OP = 'urn:ietf:params:scim:api:messages:2.0:PatchOp';

export const DEFAULT_VIGIL_GROUP_ROLES = [
  { group: 'axonwall-admin', role_id: 'role-admin' },
  { group: 'vigilante-admin', role_id: 'role-admin' },
  { group: 'axonwall-operator', role_id: 'role-analyst' },
  { group: 'vigilante-operator', role_id: 'role-analyst' },
  { group: 'axonwall-readonly', role_id: 'role-viewer' },
  { group: 'vigilante-readonly', role_id: 'role-viewer' },
  { group: DEFAULT_VIGIL_GROUP, role_id: 'role-analyst' }
];

// ---------------------------------------------------------------------------
// Validation / safety helpers (V18, V26, V29)
// ---------------------------------------------------------------------------

const DNS_HOSTNAME_RE = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;

export function isValidDnsHostname(value) {
  return typeof value === 'string' && DNS_HOSTNAME_RE.test(value.trim());
}

export function assertDnsHostname(value, label = 'hostname') {
  const v = String(value || '').trim();
  if (!isValidDnsHostname(v)) {
    throw new Error(`Invalid ${label} '${value}': expected a DNS hostname (labels of letters/digits/hyphens separated by dots).`);
  }
  return v.toLowerCase();
}

/**
 * V29: the stored SCIM bearer token must only go to an https endpoint,
 * or to plain http on loopback / cluster-local service DNS (the
 * in-cluster backend and the temporary port-forward). Anything else —
 * arbitrary caller URLs, userinfo, query strings — is refused before
 * the token is sent.
 */
export function assertScimBaseUrl(rawUrl) {
  let u;
  try {
    u = new URL(String(rawUrl || ''));
  } catch {
    throw new Error(`Invalid SCIM base URL '${rawUrl}'.`);
  }
  if (u.username || u.password || u.search || u.hash) {
    throw new Error('SCIM base URL must not contain userinfo, query, or fragment.');
  }
  const host = u.hostname.toLowerCase();
  const isLoopback = host === '127.0.0.1' || host === 'localhost' || host === '::1';
  const isClusterLocal = host.endsWith('.svc.cluster.local');
  if (u.protocol === 'https:') return u.toString().replace(/\/+$/, '');
  if (u.protocol === 'http:' && (isLoopback || isClusterLocal)) {
    return u.toString().replace(/\/+$/, '');
  }
  throw new Error(
    `Refusing to send SCIM token to '${u.protocol}//${host}': expected https, or http on loopback/cluster-local service DNS.`
  );
}

/**
 * V18 mass-deactivation guard. An empty/partial LDAP result (renamed
 * group, wrong search base returning resultCode 0, ACL-hidden entries,
 * referrals) must never read as "deactivate everyone". Refuses when
 * desired is empty while managed users exist, or when a run would
 * deactivate more than half of the active managed users. Operators
 * doing a legitimate large removal pass force explicitly.
 */
export function assertNotMassDeactivation({
  desiredCount,
  existingActiveManaged,
  toDeactivateCount,
  previousDesiredCount = null,
  force = false
}) {
  if (force) return;
  if (desiredCount === 0 && existingActiveManaged > 0) {
    throw new Error(
      `Refusing sync: LDAP desired set is empty but ${existingActiveManaged} active SCIM user(s) are managed. ` +
      'This usually means a renamed/emptied vigil group, wrong search base, or ACL-hidden entries. ' +
      'Fix the directory/config, or pass forceMassDeactivation to proceed deliberately.'
    );
  }
  // FG-11: no >=4 floor (a 3-user org could lose 2), and exactly-50%
  // is refused too (successive half-removals ratcheted the org down
  // a half at a time under the old >50% rule).
  if (
    existingActiveManaged > 0 &&
    toDeactivateCount * 2 >= existingActiveManaged &&
    toDeactivateCount > 0
  ) {
    throw new Error(
      `Refusing sync: run would deactivate ${toDeactivateCount} of ${existingActiveManaged} active managed users (>=50%). ` +
      'This usually means a partial LDAP result. Fix the directory/config, or pass forceMassDeactivation to proceed deliberately.'
    );
  }
  // FG-11 ratchet: when the caller knows the last successful desired
  // count, a desired set that shrank by half or more is refused even
  // if this run's deactivation fraction looks small.
  if (
    Number.isFinite(previousDesiredCount) && previousDesiredCount > 0 &&
    desiredCount * 2 <= previousDesiredCount
  ) {
    throw new Error(
      `Refusing sync: LDAP desired set shrank from ${previousDesiredCount} (last successful run) to ${desiredCount} (>=50% shrink). ` +
      'This usually means a partial LDAP result. Fix the directory/config, or pass forceMassDeactivation to proceed deliberately.'
    );
  }
}

/**
 * FG-11: group-membership fraction guard. The old guard only refused
 * emptying a role group; stripping 99% of members PATCHed through.
 */
export function assertNotGroupStrip({ groupCn, currentCount, desiredCount, force = false }) {
  if (force || !currentCount || currentCount <= 0) return;
  const removed = currentCount - desiredCount;
  if (desiredCount === 0 || removed * 2 >= currentCount) {
    throw new Error(
      `Refusing sync: tracked group '${groupCn}' would drop from ${currentCount} to ${desiredCount} member(s) (>=50% strip). ` +
      'Renamed group or partial LDAP result? Pass forceMassDeactivation to proceed deliberately.'
    );
  }
}

/**
 * AB-18: narrow LDAP egress to the resolved server address(es).
 * IP hosts become /32 (or /128); hostnames are resolved when
 * possible. Returns null when the target cannot be narrowed — the
 * manifest builders then REFUSE to emit wide (0.0.0.0/0) egress
 * unless the operator explicitly opts in (allowWideLdapEgress /
 * VIGILANTE_LDAP_ALLOW_WIDE_EGRESS=1). options.dnsLookup is
 * injectable for tests (same convention as engine/artex.js).
 */
export async function resolveLdapEgressCidrs(podLdapTarget, options = {}) {
  const host = String(podLdapTarget?.host || '').replace(/^\[|\]$/g, '');
  if (!host) return null;
  if (net.isIPv4(host)) return [`${host}/32`];
  if (net.isIPv6(host)) return [`${host}/128`];
  const lookup = options.dnsLookup || ((h) => dns.lookup(h, { all: true }));
  try {
    const records = await lookup(host);
    const list = Array.isArray(records) ? records : [records];
    const cidrs = list
      .map((r) => (typeof r === 'string' ? { address: r, family: net.isIPv6(r) ? 6 : 4 } : r))
      .filter((r) => r && r.address)
      .map((r) => (r.family === 6 ? `${r.address}/128` : `${r.address}/32`));
    return cidrs.length ? cidrs : null;
  } catch {
    return null;
  }
}

/**
 * AB-18: explicit operator opt-in to wide (0.0.0.0/0) LDAP egress.
 * The option wins when true; the env var exists because the module
 * installers do not thread an option through yet, and an opt-in
 * nobody can set is not an opt-in.
 */
export function ldapWideEgressOptedIn(optionValue) {
  if (optionValue === true) return true;
  const env = process.env.VIGILANTE_LDAP_ALLOW_WIDE_EGRESS;
  return env === '1' || env === 'true';
}

function wideLdapEgressError(host) {
  return new Error(
    `Refusing to emit 0.0.0.0/0 LDAP egress: target host '${host || '(empty)'}' could not be narrowed to an address. ` +
    'This is expected when the name only resolves inside the cluster (e.g. host.k3d.internal or an in-cluster ' +
    'Service DNS name) and cannot be resolved from this machine. Remedies: set podUri to an IP-literal LDAP URI, ' +
    'pass ldapEgressCidrs explicitly, or opt in to wide egress (allowWideLdapEgress option / ' +
    'VIGILANTE_LDAP_ALLOW_WIDE_EGRESS=1) and accept 0.0.0.0/0 on the LDAP port.'
  );
}

function ldapEgressRule(podLdapTarget, ldapEgressCidrs, { allowWideLdapEgress = false } = {}) {
  const port = Number(podLdapTarget?.port) || 389;
  const host = String(podLdapTarget?.host || '').replace(/^\[|\]$/g, '');
  // An empty array is "no narrowing", not a rule with no destinations
  // (k8s reads an empty/missing `to` as all destinations).
  const provided = Array.isArray(ldapEgressCidrs) && ldapEgressCidrs.length ? ldapEgressCidrs : null;
  const cidrs = provided ||
    (net.isIPv4(host) ? [`${host}/32`] : net.isIPv6(host) ? [`${host}/128`] : null);
  // AB-18 fail-closed: unresolvable hostname targets no longer keep
  // 0.0.0.0/0 on the LDAP port by default. Wide egress is an
  // explicit operator opt-in, never the fallback.
  if (!cidrs && !allowWideLdapEgress) {
    throw wideLdapEgressError(host);
  }
  return {
    to: cidrs
      ? cidrs.map((cidr) => ({ ipBlock: { cidr } }))
      : [{ ipBlock: { cidr: '0.0.0.0/0' } }],
    ports: [{ protocol: 'TCP', port }]
  };
}

const BOOTSTRAP_PYTHON_SCRIPT = String.raw`
import json
import sys
import time
import uuid

payload = json.load(sys.stdin)

from core.storage.unit_of_work import unit_of_work
from core.storage.models import SystemConfig, User
from core.auth import directory_sync, password_hash, principals, sso_settings
from core.auth.identity import claim_sign_in_names
from core.time import utcnow

discovery_url = payload["discoveryUrl"]
expected_issuer = payload["issuer"]
client_id = payload["clientId"]
group_roles_in = payload["groupRoles"]
default_role_id = payload["defaultRoleId"]
require_sso = bool(payload.get("requireSso", False))
bg_username = payload.get("breakGlassUsername", "vigil-breakglass")
bg_password = payload["breakGlassPassword"]
bg_recovery_codes = payload["breakGlassRecoveryCodes"]
force_remint = bool(payload.get("forceRemint", False))

resolved_issuer = None
last_discover_err = None
for _ in range(5):
    try:
        resolved_issuer = sso_settings.discover(discovery_url)
        last_discover_err = None
        break
    except Exception as exc:
        last_discover_err = str(exc)
        time.sleep(2)

# V21: discovery failure or an issuer that is not exactly the expected
# Dex issuer must fail bootstrap BEFORE any DB write. Previously the
# script proceeded with the expected issuer after 5 failures, and
# stored whatever issuer discovery returned without comparing it.
if last_discover_err is not None or not resolved_issuer:
    print(json.dumps({"ok": False, "error": "OIDC discovery failed: " + str(last_discover_err)}))
    sys.exit(1)
if str(resolved_issuer).rstrip("/") != str(expected_issuer).rstrip("/"):
    print(json.dumps({"ok": False, "error": "OIDC issuer mismatch: discovery returned a different issuer than expected; refusing to configure SSO trust."}))
    sys.exit(1)
resolved_issuer = expected_issuer

with unit_of_work() as session:
    bg_user = session.query(User).filter(User.username == bg_username).one_or_none()
    bg_created = False
    bg_password_set = False
    bg_recovery_codes_set = False
    # V22: refuse to adopt a pre-existing account that is not already
    # the marked break-glass user (e.g. an LDAP-synced uid of the same
    # name). Adoption forcibly promoted it to role-admin while keeping
    # its existing password. Also never silently re-enable/re-promote
    # a deliberately disabled/demoted break-glass account.
    if bg_user is not None and bg_user.break_glass_at is None:
        print(json.dumps({"ok": False, "error": "A non-break-glass user named '" + bg_username + "' already exists; refusing to adopt/promote it. Rename or remove that account first."}))
        sys.exit(1)
    if bg_user is not None and (not bg_user.is_active or bg_user.role_id != "role-admin"):
        print(json.dumps({"ok": False, "error": "Break-glass account exists but is disabled or demoted; refusing to silently re-enable/re-promote it. Restore it deliberately in Vigil first."}))
        sys.exit(1)
    if bg_user is None:
        bg_email = "breakglass@axonwall.local"
        claim_sign_in_names(session, bg_username, bg_email)
        bg_user = User(
            user_id=f"user-{uuid.uuid4().hex[:12]}",
            username=bg_username,
            email=bg_email,
            password_hash=password_hash.hash(bg_password),
            full_name="Axonwall Break-Glass Admin",
            role_id="role-admin",
            is_active=True,
            is_verified=True,
            service_account=False,
        )
        bg_user.mfa_recovery_codes = password_hash.hash_set(bg_recovery_codes)
        bg_password_set = True
        bg_recovery_codes_set = True
        bg_user.break_glass_at = utcnow()
        principals.add_for_user(session, bg_user)
        session.add(bg_user)
        session.flush()
        bg_created = True
    else:
        # Existing marked break-glass account: only fill in credentials
        # that are actually missing, and report exactly what was set so
        # the caller never writes a Secret with unapplied values (V22).
        if not bg_user.password_hash:
            bg_user.password_hash = password_hash.hash(bg_password)
            bg_password_set = True
        if not bg_user.mfa_recovery_codes:
            bg_user.mfa_recovery_codes = password_hash.hash_set(bg_recovery_codes)
            bg_recovery_codes_set = True
        session.flush()

    old, found = sso_settings.read_row(session, lock=True)
    new_version = old.version + 1
    group_roles = [
        sso_settings.GroupRole(group=item["group"], role_id=item["role_id"])
        for item in group_roles_in
    ]
    new_settings = sso_settings.SsoSettings(
        enabled=True,
        discovery_url=discovery_url,
        client_id=client_id,
        issuer=resolved_issuer,
        group_roles=group_roles,
        team_lines=old.settings.team_lines,
        mapping_author=bg_user.user_id,
        default_role_id=default_role_id,
        groups_claim="groups",
        require_sso=require_sso,
        provider_changed_at=old.settings.provider_changed_at or utcnow(),
        sync_enabled=old.settings.sync_enabled,
        directory_id_claim="sub",
    )
    doc = {**new_settings.model_dump(mode="json"), "version": new_version}
    if not found:
        row = SystemConfig(
            key=sso_settings.KEY,
            value=doc,
            updated_by=bg_user.user_id,
            updated_at=utcnow(),
        )
        session.add(row)
    else:
        row = session.get(SystemConfig, sso_settings.KEY)
        row.value = doc
        row.updated_by = bg_user.user_id
        row.updated_at = utcnow()
    session.flush()

    scim_token = None
    if not new_settings.sync_enabled:
        scim_token = directory_sync.turn_on(session, bg_user, "sub")
    elif force_remint:
        scim_token = directory_sync.remint(session, bg_user)

    final_stored, _ = sso_settings.read_row(session)

print(json.dumps({
    "ok": True,
    "issuer": resolved_issuer,
    "discoverWarning": last_discover_err,
    "breakGlassCreated": bg_created,
    "breakGlassPasswordSet": bg_password_set,
    "breakGlassRecoveryCodesSet": bg_recovery_codes_set,
    "breakGlassUserId": bg_user.user_id,
    "syncEnabled": final_stored.settings.sync_enabled,
    "version": final_stored.version,
    "scimToken": scim_token,
}))
`;

/**
 * Derive DNS domain from an LDAP baseDN (e.g. `dc=axonwall,dc=local` -> `axonwall.local`).
 */
export function deriveDomainFromBaseDn(baseDN) {
  const labels = [];
  for (const rawPart of String(baseDN || '').split(',')) {
    const part = rawPart.trim();
    if (/^dc=/i.test(part)) {
      const val = part.slice(3).trim();
      if (val) labels.push(val);
    }
  }
  return labels.length > 0 ? labels.join('.') : 'axonwall.local';
}

/**
 * Derive a deterministic email address for an LDAP user when `mail` is absent.
 */
export function deriveUserEmail(username, explicitEmail, baseDN) {
  const mail = String(explicitEmail || '').trim();
  if (mail && mail.includes('@') && !/[\r\n\0\s]/.test(mail)) return mail;
  return `${String(username || '').trim()}@${deriveDomainFromBaseDn(baseDN)}`;
}

function encodeProtobufVarint(n) {
  const bytes = [];
  let v = n >>> 0;
  while (v >= 0x80) {
    bytes.push((v & 0x7f) | 0x80);
    v >>>= 7;
  }
  bytes.push(v);
  return Buffer.from(bytes);
}

function encodeProtobufStringField(fieldNum, strValue) {
  const text = String(strValue || '');
  if (!text) return Buffer.alloc(0);
  const strBuf = Buffer.from(text, 'utf8');
  const tag = (fieldNum << 3) | 2;
  return Buffer.concat([encodeProtobufVarint(tag), encodeProtobufVarint(strBuf.length), strBuf]);
}

/**
 * Encode Dex's `IDTokenSubject { string user_id = 1; string conn_id = 2; }` protobuf
 * message using unpadded base64url (RFC 4648 §5), matching dexidp/dex and axonwalld Go.
 */
export function encodeDexSubject(userId, connId = DEFAULT_DEX_CONNECTOR_ID) {
  const buf = Buffer.concat([
    encodeProtobufStringField(1, userId),
    encodeProtobufStringField(2, connId)
  ]);
  return buf.toString('base64url');
}

/**
 * Compute Vigil backend Kubernetes Service / Deployment name matching `_helpers.tpl`.
 */
export function resolveVigilBackendServiceName(releaseName = 'vigil') {
  const rel = String(releaseName || 'vigil').trim() || 'vigil';
  const truncated = rel.slice(0, 63).replace(/-+$/, '');
  const full = truncated.includes('vigil') ? truncated : `${truncated}-vigil`.slice(0, 63).replace(/-+$/, '');
  return `${full}-backend`.slice(0, 63).replace(/-+$/, '');
}

function pickHostBridgeIpv4() {
  const interfaces = os.networkInterfaces();
  const preferredPrefixes = ['cni0', 'flannel', 'br-', 'docker', 'eth', 'en'];
  const candidates = [];
  for (const [name, addrs] of Object.entries(interfaces)) {
    for (const addr of addrs || []) {
      if (addr && addr.family === 'IPv4' && !addr.internal && addr.address) {
        const score = preferredPrefixes.findIndex(p => name.startsWith(p));
        candidates.push({ address: addr.address, score: score === -1 ? 99 : score });
      }
    }
  }
  candidates.sort((a, b) => a.score - b.score);
  return candidates[0]?.address || null;
}

/**
 * Resolve an OpenLDAP target reachable from Kubernetes pods in the cluster.
 */
export function resolvePodReachableLdapTarget(ldapCfg, provider = null) {
  const explicitPodUri = ldapCfg?.podUri ? String(ldapCfg.podUri).trim() : '';
  if (explicitPodUri) {
    const parsed = parseLdapTarget(explicitPodUri);
    // No TLS downgrade via podUri: ldaps configured, ldap pod target
    // would send the bind password in cleartext from the pod.
    const configured = parseLdapTarget(ldapCfg?.uri || 'ldap://127.0.0.1:389');
    if (configured.isTls && !parsed.isTls) {
      throw new Error('podUri uses ldap:// while the configured LDAP URI uses ldaps://; refusing TLS downgrade for pod bind.');
    }
    const scheme = parsed.isTls ? 'ldaps' : 'ldap';
    return {
      uri: explicitPodUri,
      scheme,
      host: parsed.host,
      port: parsed.port,
      useTls: Boolean(parsed.isTls)
    };
  }

  const parsed = parseLdapTarget(ldapCfg?.uri || 'ldap://127.0.0.1:389');
  const scheme = parsed.isTls ? 'ldaps' : 'ldap';
  let host = parsed.host;
  if (host === '127.0.0.1' || host === 'localhost' || host === '::1') {
    if (provider === 'k3d') {
      host = 'host.k3d.internal';
    } else {
      host = pickHostBridgeIpv4();
      if (!host) {
        // Previously fell back to host.k3d.internal on k3s hosts, a
        // name that does not resolve there — sync then failed obscurely
        // (or, worse, resolved somewhere unexpected).
        throw new Error('Cannot determine a pod-reachable host address for the local LDAP server; set podUri explicitly.');
      }
    }
  }

  const uriHost = host.includes(':') && !host.startsWith('[') ? `[${host}]` : host;
  return {
    uri: `${scheme}://${uriHost}:${parsed.port}`,
    scheme,
    host,
    port: parsed.port,
    useTls: Boolean(parsed.isTls)
  };
}

function extractPemCertificates(pemText) {
  const matches = String(pemText || '').match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g);
  return matches ? matches.map(m => m.trim()) : [];
}

/**
 * Build a combined CA PEM bundle containing system CAs + mkcert Root CA + ingress cert + optional LDAP CA.
 */
export async function buildCombinedCaBundlePem({
  certPath = null,
  extraCaFiles = [],
  includeSystemCas = true,
  includeMkcertRoot = false
} = {}) {
  // V32: the mkcert root CA is NOT bundled by default. Bundling it made
  // every cert the local mkcert CA ever issues trusted by the Vigil
  // backend's SSO discovery and the sync CronJob. Operators whose
  // ingress cert is mkcert-issued must opt in explicitly
  // (includeMkcertRoot / prepare allowMkcertRoot), accepting that trust.
  const seen = new Set();
  const blocks = [];

  const appendPem = (text) => {
    for (const block of extractPemCertificates(text)) {
      if (!seen.has(block)) {
        seen.add(block);
        blocks.push(block);
      }
    }
  };

  if (includeSystemCas) {
    const systemCandidates = [
      '/etc/ssl/certs/ca-certificates.crt',
      '/etc/pki/tls/certs/ca-bundle.crt',
      '/etc/ssl/cert.pem'
    ];
    for (const candidate of systemCandidates) {
      if (fsSync.existsSync(candidate)) {
        try {
          appendPem(await fs.readFile(candidate, 'utf8'));
          break;
        } catch {
          // try next system bundle path
        }
      }
    }
  }

  if (includeMkcertRoot) {
    try {
      const { stdout: caRoot } = await execa('mkcert', ['-CAROOT'], { reject: false });
      const rootCa = caRoot?.trim() ? path.join(caRoot.trim(), 'rootCA.pem') : null;
      if (rootCa && fsSync.existsSync(rootCa)) {
        appendPem(await fs.readFile(rootCa, 'utf8'));
      }
    } catch {
      // mkcert optional
    }
    const defaultMkcertRoot = path.join(os.homedir(), '.local', 'share', 'mkcert', 'rootCA.pem');
    if (fsSync.existsSync(defaultMkcertRoot)) {
      try {
        appendPem(await fs.readFile(defaultMkcertRoot, 'utf8'));
      } catch {
        // ignore unreadable fallback
      }
    }
  }

  // V32: explicitly configured CA files must exist, be readable, and
  // contain a certificate. Silently skipping them produced a bundle
  // missing the LDAP/ingress CA (TLS then failed obscurely, or an
  // empty bundle was applied).
  for (const filePath of [certPath, ...(extraCaFiles || [])]) {
    if (!filePath) continue;
    let text;
    try {
      text = await fs.readFile(filePath, 'utf8');
    } catch (err) {
      throw new Error(`Configured CA file '${filePath}' is unreadable: ${err.message}`);
    }
    const certs = extractPemCertificates(text);
    if (certs.length === 0) {
      throw new Error(`Configured CA file '${filePath}' contains no PEM certificate.`);
    }
    appendPem(text);
  }

  return blocks.length > 0 ? `${blocks.join('\n')}\n` : '';
}

export function buildVigilCaBundleConfigMapYaml({
  namespace = 'vigil-soc',
  configMapName = 'vigil-ca-bundle',
  caBundlePem = ''
}) {
  if (!String(caBundlePem || '').trim()) {
    throw new Error('Refusing to apply an empty CA bundle ConfigMap (TLS trust would be silently absent).');
  }
  return yamlDump({
    apiVersion: 'v1',
    kind: 'ConfigMap',
    metadata: {
      name: configMapName,
      namespace,
      labels: {
        'app.kubernetes.io/part-of': 'vigil-ldap-integration'
      }
    },
    data: {
      'ca.crt': caBundlePem
    }
  });
}

/**
 * Build additive Helm values enabling Vigil's custom CA bundle, SSO client secret, and canonical frontend URL.
 */
export function buildVigilLdapHelmValuesOverride({
  ingressHost,
  dexSecretName = 'vigil-dex-client',
  caBundleConfigMapName = 'vigil-ca-bundle'
}) {
  assertDnsHostname(ingressHost, 'ingressHost');
  return {
    caBundle: {
      existingConfigMap: caBundleConfigMapName,
      key: 'ca.crt'
    },
    backend: {
      extraEnv: [
        {
          name: 'VIGIL_SSO_CLIENT_SECRET',
          valueFrom: {
            secretKeyRef: {
              name: dexSecretName,
              key: 'clientSecret'
            }
          }
        },
        {
          name: 'VIGIL_FRONTEND_URL',
          value: `https://${ingressHost}`
        }
      ]
    }
  };
}

/**
 * Build Kubernetes manifests (Secret, ConfigMap, Deployment, Service, Ingress) for Dex OIDC-to-LDAP bridge.
 */
export function buildDexManifests({
  namespace = 'vigil-soc',
  ingressHost,
  tlsSecretName,
  ldapCfg,
  podLdapTarget,
  clientSecret,
  clientId = DEFAULT_DEX_CLIENT_ID,
  connectorId = DEFAULT_DEX_CONNECTOR_ID,
  caBundleConfigMapName = 'vigil-ca-bundle',
  dexImage = DEFAULT_DEX_IMAGE,
  ingressNamespace = 'kube-system',
  ingressPodLabels = { 'app.kubernetes.io/name': 'traefik' },
  ldapEgressCidrs = null,
  allowWideLdapEgress = false
}) {
  assertDnsHostname(ingressHost, 'ingressHost');
  if (!String(clientSecret || '').trim()) {
    throw new Error('buildDexManifests: clientSecret must be non-empty.');
  }
  if (ldapCfg?.bindDN && !String(ldapCfg?.bindPassword || '')) {
    throw new Error('buildDexManifests: LDAP bindDN is configured but bindPassword is empty (half-configured bind).');
  }
  const issuerUrl = `https://${ingressHost}/dex`;
  const callbackUrl = `https://${ingressHost}/api/auth/sso/callback`;

  const ldapConnectorConfig = {
    host: `${podLdapTarget.host}:${podLdapTarget.port}`,
    insecureNoSSL: !podLdapTarget.useTls,
    insecureSkipVerify: ldapCfg?.tlsRejectUnauthorized === false,
    ...(podLdapTarget.useTls ? { rootCA: '/etc/dex/ca/ca.crt' } : {}),
    ...(ldapCfg?.bindDN ? { bindDN: ldapCfg.bindDN, bindPW: '$DEX_LDAP_BIND_PASSWORD' } : {}),
    userSearch: {
      baseDN: ldapCfg?.userSearchBase || `ou=users,${ldapCfg?.baseDN || 'dc=axonwall,dc=local'}`,
      filter: '(uid=*)',
      username: 'uid',
      idAttr: 'uid',
      emailAttr: 'mail',
      nameAttr: 'cn'
    },
    groupSearch: {
      baseDN: ldapCfg?.groupSearchBase || `ou=groups,${ldapCfg?.baseDN || 'dc=axonwall,dc=local'}`,
      filter: '(|(objectClass=posixGroup)(objectClass=groupOfNames)(objectClass=groupOfUniqueNames))',
      userMatchers: [
        { userAttr: 'uid', groupAttr: 'memberUid' },
        { userAttr: 'DN', groupAttr: 'member' }
      ],
      nameAttr: 'cn'
    }
  };

  const dexConfigYaml = yamlDump({
    issuer: issuerUrl,
    storage: { type: 'memory' },
    web: { http: '0.0.0.0:5556' },
    oauth2: { skipApprovalScreen: true },
    staticClients: [
      {
        id: clientId,
        name: 'Vigil SOC',
        secretEnv: 'DEX_VIGIL_CLIENT_SECRET',
        redirectURIs: [callbackUrl]
      }
    ],
    connectors: [
      {
        type: 'ldap',
        id: connectorId,
        name: 'Axonwall OpenLDAP',
        config: ldapConnectorConfig
      }
    ]
  });

  const secretDoc = {
    apiVersion: 'v1',
    kind: 'Secret',
    metadata: {
      name: 'vigil-dex-client',
      namespace,
      labels: { 'app.kubernetes.io/part-of': 'vigil-ldap-integration' }
    },
    type: 'Opaque',
    stringData: {
      clientSecret: String(clientSecret || ''),
      ldapBindPassword: String(ldapCfg?.bindPassword || '')
    }
  };

  const configMapDoc = {
    apiVersion: 'v1',
    kind: 'ConfigMap',
    metadata: {
      name: 'vigil-dex-config',
      namespace,
      labels: { 'app.kubernetes.io/part-of': 'vigil-ldap-integration' }
    },
    data: {
      'config.yaml': dexConfigYaml
    }
  };

  const deploymentDoc = {
    apiVersion: 'apps/v1',
    kind: 'Deployment',
    metadata: {
      name: 'vigil-dex',
      namespace,
      labels: {
        app: 'vigil-dex',
        'app.kubernetes.io/name': 'vigil-dex',
        'app.kubernetes.io/part-of': 'vigil-ldap-integration'
      }
    },
    spec: {
      replicas: 1,
      selector: {
        matchLabels: { app: 'vigil-dex' }
      },
      template: {
        metadata: {
          labels: {
            app: 'vigil-dex',
            'app.kubernetes.io/name': 'vigil-dex',
            'app.kubernetes.io/part-of': 'vigil-ldap-integration'
          }
        },
        spec: {
          automountServiceAccountToken: false,
          securityContext: {
            runAsNonRoot: true,
            runAsUser: 1001,
            runAsGroup: 1001,
            seccompProfile: { type: 'RuntimeDefault' }
          },
          containers: [
            {
              name: 'dex',
              image: dexImage,
              args: ['dex', 'serve', '/etc/dex/config.yaml'],
              ports: [{ name: 'http', containerPort: 5556 }],
              env: [
                {
                  name: 'DEX_VIGIL_CLIENT_SECRET',
                  valueFrom: {
                    secretKeyRef: { name: 'vigil-dex-client', key: 'clientSecret' }
                  }
                },
                {
                  name: 'DEX_LDAP_BIND_PASSWORD',
                  valueFrom: {
                    secretKeyRef: { name: 'vigil-dex-client', key: 'ldapBindPassword' }
                  }
                }
              ],
              securityContext: {
                allowPrivilegeEscalation: false,
                readOnlyRootFilesystem: true,
                capabilities: { drop: ['ALL'] }
              },
              resources: {
                requests: { cpu: '50m', memory: '64Mi' },
                limits: { cpu: '500m', memory: '256Mi' }
              },
              readinessProbe: {
                httpGet: { path: '/dex/healthz', port: 'http' },
                initialDelaySeconds: 3,
                periodSeconds: 5
              },
              livenessProbe: {
                httpGet: { path: '/dex/healthz', port: 'http' },
                initialDelaySeconds: 10,
                periodSeconds: 10
              },
              volumeMounts: [
                { name: 'dex-config', mountPath: '/etc/dex/config.yaml', subPath: 'config.yaml', readOnly: true },
                { name: 'ca-bundle', mountPath: '/etc/dex/ca', readOnly: true }
              ]
            }
          ],
          volumes: [
            { name: 'dex-config', configMap: { name: 'vigil-dex-config' } },
            { name: 'ca-bundle', configMap: { name: caBundleConfigMapName } }
          ]
        }
      }
    }
  };

  const serviceDoc = {
    apiVersion: 'v1',
    kind: 'Service',
    metadata: {
      name: 'vigil-dex',
      namespace,
      labels: { app: 'vigil-dex', 'app.kubernetes.io/part-of': 'vigil-ldap-integration' }
    },
    spec: {
      type: 'ClusterIP',
      selector: { app: 'vigil-dex' },
      ports: [{ name: 'http', port: 5556, targetPort: 'http' }]
    }
  };

  const ingressDoc = {
    apiVersion: 'networking.k8s.io/v1',
    kind: 'Ingress',
    metadata: {
      name: 'vigil-dex',
      namespace,
      annotations: {
        // V27: HTTPS only. The 'web' (HTTP) entrypoint let LDAP
        // passwords be submitted to Dex over cleartext HTTP.
        'traefik.ingress.kubernetes.io/router.entrypoints': 'websecure'
      },
      labels: { app: 'vigil-dex', 'app.kubernetes.io/part-of': 'vigil-ldap-integration' }
    },
    spec: {
      ingressClassName: 'traefik',
      tls: [
        {
          secretName: tlsSecretName,
          hosts: [ingressHost]
        }
      ],
      rules: [
        {
          host: ingressHost,
          http: {
            paths: [
              {
                path: '/dex',
                pathType: 'Prefix',
                backend: {
                  service: { name: 'vigil-dex', port: { number: 5556 } }
                }
              }
            ]
          }
        }
      ]
    }
  };

  // V27: NetworkPolicy — Dex only needs ingress on its HTTP port
  // (from Traefik) and egress to DNS + the LDAP server. Default-deny
  // everything else for the Dex pod.
  const networkPolicyDoc = {
    apiVersion: 'networking.k8s.io/v1',
    kind: 'NetworkPolicy',
    metadata: {
      name: 'vigil-dex',
      namespace,
      labels: { 'app.kubernetes.io/part-of': 'vigil-ldap-integration' }
    },
    spec: {
      podSelector: { matchLabels: { app: 'vigil-dex' } },
      policyTypes: ['Ingress', 'Egress'],
      ingress: [
        {
          // AB-18: Dex (holds the LDAP bind) only from the ingress
          // controller pods, not any pod in the cluster.
          from: [{
            namespaceSelector: { matchLabels: { 'kubernetes.io/metadata.name': ingressNamespace } },
            ...(ingressPodLabels && Object.keys(ingressPodLabels).length
              ? { podSelector: { matchLabels: ingressPodLabels } }
              : {})
          }],
          ports: [{ protocol: 'TCP', port: 5556 }]
        }
      ],
      egress: [
        {
          to: [{ namespaceSelector: { matchLabels: { 'kubernetes.io/metadata.name': 'kube-system' } } }],
          ports: [
            { protocol: 'UDP', port: 53 },
            { protocol: 'TCP', port: 53 }
          ]
        },
        ldapEgressRule(podLdapTarget, ldapEgressCidrs, { allowWideLdapEgress })
      ]
    }
  };

  return [secretDoc, configMapDoc, deploymentDoc, serviceDoc, ingressDoc, networkPolicyDoc].map(d => yamlDump(d)).join('\n---\n');
}

function buildInClusterSyncScriptSource() {
  // NOTE (V24): this embedded cron reconciler duplicates the local
  // reconciler (reconcileLdapUsersToVigilScim + listLdapUsersForVigilSync).
  // It is kept behaviourally in parity by hand: memberOf merge,
  // case-insensitive group/member matching, DN RDN parsing, referral
  // errors, half-configured-bind refusal, mass-deactivation and
  // group-empty guards, pagination, timeouts, and honest ok/exit.
  // Generating it from the shared source is the durable fix; any
  // change to one reconciler MUST be mirrored here (and vice versa).
  return String.raw`import fs from 'node:fs';
import net from 'node:net';
import tls from 'node:tls';

const LDAP_URI = process.env.POD_LDAP_URI || 'ldap://127.0.0.1:389';
const BASE_DN = process.env.LDAP_BASE_DN || 'dc=axonwall,dc=local';
const USER_BASE = process.env.LDAP_USER_SEARCH_BASE || ('ou=users,' + BASE_DN);
const GROUP_BASE = process.env.LDAP_GROUP_SEARCH_BASE || ('ou=groups,' + BASE_DN);
const BIND_DN = process.env.LDAP_BIND_DN || '';
const BIND_PW = process.env.LDAP_BIND_PASSWORD || '';
const VIGIL_GROUP = process.env.VIGIL_GROUP || 'vigil';
const DEX_CONN_ID = process.env.DEX_CONNECTOR_ID || 'axonwall-ldap';
const SCIM_BASE = (process.env.SCIM_BASE_URL || '').replace(/\/+$/, '');
const SCIM_TOKEN = process.env.SCIM_TOKEN || '';
const REJECT_UNAUTH = process.env.LDAP_TLS_REJECT_UNAUTHORIZED !== 'false';
const CA_FILE = process.env.LDAP_TLS_CA_FILE || '';
const ROLE_GROUPS = ${JSON.stringify(DEFAULT_VIGIL_GROUP_ROLES.map(r => r.group))};

if (!SCIM_BASE || !SCIM_TOKEN) {
  console.error('[vigil-ldap-sync] Missing SCIM_BASE_URL or SCIM_TOKEN');
  process.exit(1);
}
// V29: bearer token only to https or cluster-local/loopback http.
{
  const u = new URL(SCIM_BASE);
  const host = u.hostname.toLowerCase();
  const okHost = host === '127.0.0.1' || host === 'localhost' || host === '::1' || host.endsWith('.svc.cluster.local');
  if (u.username || u.password || !(u.protocol === 'https:' || (u.protocol === 'http:' && okHost))) {
    console.error('[vigil-ldap-sync] Refusing SCIM_BASE_URL scheme/host');
    process.exit(1);
  }
  const lu = new URL(LDAP_URI);
  if (lu.protocol !== 'ldap:' && lu.protocol !== 'ldaps:') {
    console.error('[vigil-ldap-sync] Refusing LDAP_URI scheme ' + lu.protocol);
    process.exit(1);
  }
  // V18: half-configured bind must not fall back to anonymous.
  if (Boolean(BIND_DN) !== Boolean(BIND_PW)) {
    console.error('[vigil-ldap-sync] LDAP bind DN/password half-configured; refusing anonymous fallback');
    process.exit(1);
  }
}
const ALLOW_MASS = process.env.VIGIL_SYNC_ALLOW_MASS_DEACTIVATION === 'true';
const warnings = [];
let skipped = 0;

function berLen(len) {
  if (len < 0x80) return Buffer.from([len]);
  const bytes = [];
  let n = len;
  while (n > 0) { bytes.unshift(n & 0xff); n >>>= 8; }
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
  while (v > 0) { bytes.unshift(v & 0xff); v >>>= 8; }
  if (bytes[0] & 0x80) bytes.unshift(0x00);
  return berEl(0x02, Buffer.from(bytes));
}
function berOct(s) { return berEl(0x04, Buffer.from(String(s || ''), 'utf8')); }
function berSeq(parts) { return berEl(0x30, Buffer.concat(parts)); }
function berDecLen(buf, o) {
  const f = buf[o];
  if (f < 0x80) return { len: f, next: o + 1 };
  const c = f & 0x7f;
  let l = 0;
  for (let i = 0; i < c; i++) l = (l << 8) | buf[o + 1 + i];
  return { len: l, next: o + 1 + c };
}
function berDecEl(buf, o = 0) {
  const tag = buf[o];
  const { len, next } = berDecLen(buf, o + 1);
  return { tag, value: buf.subarray(next, next + len), nextOffset: next + len };
}
function berChildren(buf) {
  const out = [];
  let o = 0;
  while (o < buf.length) {
    const el = berDecEl(buf, o);
    out.push(el);
    o = el.nextOffset;
  }
  return out;
}
function encodeFilter(expr) {
  const s = expr.trim();
  const inner = s.startsWith('(') && s.endsWith(')') ? s.slice(1, -1).trim() : s;
  const idx = inner.indexOf('=');
  const attr = inner.slice(0, idx).trim();
  const val = inner.slice(idx + 1).trim();
  if (val === '*') return berEl(0x87, Buffer.from(attr, 'utf8'));
  return berEl(0xa3, Buffer.concat([berOct(attr), berOct(val)]));
}

async function ldapQueryAll() {
  const u = new URL(LDAP_URI);
  const isTls = u.protocol === 'ldaps:';
  const port = u.port ? Number(u.port) : (isTls ? 636 : 389);
  const host = u.hostname;
  const sock = await new Promise((resolve, reject) => {
    let s;
    const timer = setTimeout(() => { try { s?.destroy(); } catch {} reject(new Error('LDAP connect timed out')); }, 15000);
    const onErr = (e) => { clearTimeout(timer); reject(e); };
    if (isTls) {
      const opts = { host, port, rejectUnauthorized: REJECT_UNAUTH };
      if (CA_FILE && fs.existsSync(CA_FILE)) opts.ca = [fs.readFileSync(CA_FILE)];
      s = tls.connect(opts, () => { clearTimeout(timer); resolve(s); });
    } else {
      s = net.connect({ host, port }, () => { clearTimeout(timer); resolve(s); });
    }
    s.setTimeout(30000, () => s.destroy(new Error('LDAP socket idle timeout')));
    s.on('error', onErr);
  });

  let buf = Buffer.alloc(0);
  let msgId = 1;
  let pending = null;
  sock.on('error', (e) => {
    const p = pending; pending = null;
    if (p) p.reject(e);
  });
  sock.on('data', (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    if (buf.length > 16 * 1024 * 1024) {
      const p = pending; pending = null;
      if (p) p.reject(new Error('LDAP response exceeded 16 MiB cap'));
      sock.destroy();
      return;
    }
    while (buf.length >= 2) {
      let l;
      try { l = berDecLen(buf, 1); } catch { return; }
      const total = l.next + l.len;
      if (buf.length < total) return;
      const msg = buf.subarray(0, total);
      buf = buf.subarray(total);
      const top = berDecEl(msg, 0);
      const ch = berChildren(top.value);
      const op = ch[1];
      if (!pending || !op) continue;
      if (op.tag === 0x73 && pending.type === 'search') {
        // Referral: partial results must never drive deactivation.
        const p = pending; pending = null;
        p.reject(new Error('LDAP search returned a referral; refusing partial results'));
        continue;
      }
      if (op.tag === 0x61 && pending.type === 'bind') {
        const rc = berChildren(op.value)[0].value[0] || 0;
        const p = pending; pending = null;
        p.resolve(rc);
      } else if (op.tag === 0x64 && pending.type === 'search') {
        const sc = berChildren(op.value);
        const dn = sc[0].value.toString('utf8');
        const attrs = {};
        for (const a of berChildren(sc[1].value)) {
          const kv = berChildren(a.value);
          attrs[kv[0].value.toString('utf8').toLowerCase()] = berChildren(kv[1].value).map(v => v.value.toString('utf8'));
        }
        pending.entries.push({ dn, attrs });
      } else if (op.tag === 0x65 && pending.type === 'search') {
        const rc = berChildren(op.value)[0].value[0] || 0;
        const p = pending; pending = null;
        p.resolve({ resultCode: rc, entries: p.entries });
      }
    }
  });

  const bind = () => new Promise((resolve, reject) => {
    const id = msgId++;
    const timer = setTimeout(() => { pending = null; reject(new Error('LDAP bind timed out')); }, 15000);
    pending = { type: 'bind', resolve: (v) => { clearTimeout(timer); resolve(v); }, reject: (e) => { clearTimeout(timer); reject(e); } };
    const req = berEl(0x60, Buffer.concat([berInt(3), berOct(BIND_DN), berEl(0x80, Buffer.from(BIND_PW, 'utf8'))]));
    sock.write(berSeq([berInt(id), req]));
  });
  const search = (base, filter, attributes) => new Promise((resolve, reject) => {
    const id = msgId++;
    const timer = setTimeout(() => { pending = null; reject(new Error('LDAP search timed out')); }, 30000);
    pending = { type: 'search', entries: [], resolve: (v) => { clearTimeout(timer); resolve(v); }, reject: (e) => { clearTimeout(timer); reject(e); } };
    const req = berEl(0x63, Buffer.concat([
      berOct(base), berEl(0x0a, Buffer.from([2])), berEl(0x0a, Buffer.from([0])),
      berInt(0), berInt(15), berEl(0x01, Buffer.from([0])),
      encodeFilter(filter), berSeq(attributes.map(a => berOct(a)))
    ]));
    sock.write(berSeq([berInt(id), req]));
  });

  try {
    if (BIND_DN && BIND_PW) {
      const rc = await bind();
      if (rc !== 0) throw new Error('LDAP bind failed code ' + rc);
    }
    const gRes = await search(GROUP_BASE, '(cn=*)', ['cn', 'memberUid', 'member', 'uniqueMember']);
    const uRes = await search(USER_BASE, '(uid=*)', ['uid', 'cn', 'displayName', 'mail', 'memberOf', 'pwdAccountLockedTime', 'nsAccountLock', 'shadowExpire']);
    if (gRes.resultCode !== 0 || uRes.resultCode !== 0) {
      throw new Error('LDAP search failed (' + gRes.resultCode + '/' + uRes.resultCode + ')');
    }
    return { groups: gRes.entries, users: uRes.entries };
  } finally {
    sock.destroy();
  }
}

function parseFirstRdn(dn) {
  const s = String(dn || '').trim();
  let eq = -1;
  for (let i = 0; i < s.length; i++) {
    if (s[i] === '\\') { i++; continue; }
    if (s[i] === '=') { eq = i; break; }
    if (s[i] === ',' || s[i] === '+') break;
  }
  if (eq === -1) return null;
  const attr = s.slice(0, eq).trim().toLowerCase();
  const bytes = [];
  for (let i = eq + 1; i < s.length; i++) {
    const ch = s[i];
    if (ch === '\\') {
      const hex = s.slice(i + 1, i + 3);
      if (/^[0-9a-fA-F]{2}$/.test(hex)) { bytes.push(parseInt(hex, 16)); i += 2; }
      else if (i + 1 < s.length) { for (const b of Buffer.from(s[i + 1], 'utf8')) bytes.push(b); i += 1; }
      continue;
    }
    if (ch === ',' || ch === '+') break;
    for (const b of Buffer.from(ch, 'utf8')) bytes.push(b);
  }
  return { attr, value: Buffer.from(bytes).toString('utf8').trim() };
}
function deriveDomain(dn) {
  const parts = String(dn || '').split(',').map(s => s.trim()).filter(s => /^dc=/i.test(s)).map(s => s.slice(3).trim()).filter(Boolean);
  return parts.length ? parts.join('.') : 'axonwall.local';
}
function varint(n) {
  const b = [];
  let v = n >>> 0;
  while (v >= 0x80) { b.push((v & 0x7f) | 0x80); v >>>= 7; }
  b.push(v);
  return Buffer.from(b);
}
function pStr(f, s) {
  if (!s) return Buffer.alloc(0);
  const b = Buffer.from(s, 'utf8');
  return Buffer.concat([varint((f << 3) | 2), varint(b.length), b]);
}
function dexSub(uid) { return Buffer.concat([pStr(1, uid), pStr(2, DEX_CONN_ID)]).toString('base64url'); }

async function scimFetch(method, rel, body, etag) {
  const headers = { Authorization: 'Bearer ' + SCIM_TOKEN, Accept: 'application/scim+json, application/json' };
  if (body !== undefined) headers['Content-Type'] = 'application/scim+json';
  if (etag) {
    const clean = String(etag).trim().replace(/^W\//, '').replace(/^"+|"+$/g, '');
    if (clean) headers['If-Match'] = '"' + clean + '"';
  }
  const res = await fetch(SCIM_BASE + rel, { method, headers, redirect: 'error', signal: AbortSignal.timeout(15000), body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await res.text();
  if (!res.ok) {
    const err = new Error('SCIM ' + method + ' ' + rel + ' HTTP ' + res.status + ': ' + text);
    err.status = res.status;
    throw err;
  }
  return { status: res.status, data: text.trim() ? JSON.parse(text) : null };
}

async function listAll(ep) {
  const items = [];
  let startIndex = 1;
  while (true) {
    const { data } = await scimFetch('GET', ep + '?startIndex=' + startIndex + '&count=200');
    const res = data?.Resources || [];
    items.push(...res);
    const total = Number(data?.totalResults || 0);
    // Missing/zero totalResults must not truncate to the first page:
    // keep going while pages come back full.
    if (!res.length || res.length < 200 || (total > 0 && items.length >= total)) break;
    if (items.length > 200000) throw new Error('SCIM list exceeded 200000 resources');
    startIndex += res.length;
  }
  return items;
}

const { groups, users } = await ldapQueryAll();
// Case-insensitive group/member maps (canonical spelling preserved),
// matching the local reconciler. groupMap: lowerCn -> {cn, members:Set<lowerUid>, names:Map}
const groupMap = new Map();
function ensureGroup(cn) {
  const key = cn.toLowerCase();
  if (!groupMap.has(key)) groupMap.set(key, { cn, members: new Set(), names: new Map() });
  return groupMap.get(key);
}
function addMember(group, uid) {
  const key = uid.toLowerCase();
  group.members.add(key);
  if (!group.names.has(key)) group.names.set(key, uid);
}
for (const ge of groups) {
  const cn = ge.attrs.cn?.[0]?.trim();
  if (!cn) continue;
  const group = ensureGroup(cn);
  for (const m of ge.attrs.memberuid || []) if (m.trim()) addMember(group, m.trim());
  for (const d of [...(ge.attrs.member || []), ...(ge.attrs.uniquemember || [])]) {
    const rdn = parseFirstRdn(d);
    if (rdn && (rdn.attr === 'uid' || rdn.attr === 'cn') && rdn.value) addMember(group, rdn.value);
  }
}
if (!groupMap.has(VIGIL_GROUP.toLowerCase())) {
  console.error('[vigil-ldap-sync] Vigil group not found in LDAP; refusing to reconcile (would deactivate everyone)');
  process.exit(1);
}

const domain = deriveDomain(BASE_DN);
const desired = new Map();
const desiredByUid = new Map();
const seenUids = new Set();
for (const ue of users) {
  const uid = ue.attrs.uid?.[0]?.trim();
  if (!uid) continue;
  if (seenUids.has(uid.toLowerCase())) {
    console.error('[vigil-ldap-sync] Duplicate LDAP uid ' + uid + '; refusing ambiguous sync');
    process.exit(1);
  }
  seenUids.add(uid.toLowerCase());
  const locked = (ue.attrs.pwdaccountlockedtime || []).length > 0 ||
    String(ue.attrs.nsaccountlock?.[0] || '').trim().toLowerCase() === 'true' ||
    (ue.attrs.shadowexpire?.[0] !== undefined && Number(ue.attrs.shadowexpire[0]) > 0 && Number(ue.attrs.shadowexpire[0]) * 86400000 < Date.now());
  if (locked) continue;
  const userGroups = new Set();
  for (const mo of ue.attrs.memberof || []) {
    const rdn = parseFirstRdn(mo);
    const cn = rdn && rdn.attr === 'cn' ? rdn.value : mo.trim();
    if (cn) {
      // V24: memberOf merge — cron previously ignored memberOf for
      // group membership, PATCHing role groups to [] every 2 minutes
      // on memberOf-overlay directories.
      const group = ensureGroup(cn);
      userGroups.add(group.cn.toLowerCase());
      addMember(group, uid);
    }
  }
  for (const group of groupMap.values()) if (group.members.has(uid.toLowerCase())) userGroups.add(group.cn.toLowerCase());
  if (!userGroups.has(VIGIL_GROUP.toLowerCase())) continue;
  const extId = dexSub(uid);
  const rawMail = ue.attrs.mail?.[0]?.trim() || '';
  const email = rawMail.includes('@') && !/[\r\n\0\s]/.test(rawMail) ? rawMail : uid + '@' + domain;
  const display = (ue.attrs.displayname?.[0] || ue.attrs.cn?.[0] || uid).trim();
  const du = { uid, extId, email, display };
  desired.set(extId, du);
  desiredByUid.set(uid.toLowerCase(), du);
}

const existingUsers = await listAll('/Users');
const existingByExt = new Map();
for (const u of existingUsers) {
  if (!u.externalId) continue;
  if (existingByExt.has(u.externalId)) { warnings.push('duplicate SCIM externalId for ' + (u.userName || u.id)); skipped++; }
  else existingByExt.set(u.externalId, u);
}
const existingGroupsEarly = await listAll('/Groups');
{
  const managed = existingUsers.filter(u => u.active && u.externalId);
  const toDeactivate = managed.filter(u => !desired.has(u.externalId)).length;
  if (!ALLOW_MASS && desired.size === 0 && managed.length > 0) {
    console.error('[vigil-ldap-sync] Desired set empty but ' + managed.length + ' managed users exist; refusing mass deactivation');
    process.exit(1);
  }
  if (!ALLOW_MASS && managed.length > 0 && toDeactivate > 0 && toDeactivate * 2 >= managed.length) {
    console.error('[vigil-ldap-sync] Would deactivate ' + toDeactivate + '/' + managed.length + ' managed users (>=50%); refusing');
    process.exit(1);
  }
  if (!ALLOW_MASS) {
    const byExt = new Map(existingGroupsEarly.filter(g => g.externalId).map(g => [String(g.externalId).toLowerCase(), g]));
    for (const gCn of [...ROLE_GROUPS, VIGIL_GROUP]) {
      const cur = byExt.get(gCn.toLowerCase());
      const group = groupMap.get(gCn.toLowerCase());
      const desiredMembers = group ? [...group.members].filter(k => desiredByUid.has(k)).length : 0;
      const currentMembers = (cur?.members || []).length;
      if (cur && currentMembers > 0 && (desiredMembers === 0 || (currentMembers - desiredMembers) * 2 >= currentMembers)) {
        console.error('[vigil-ldap-sync] Group ' + gCn + ' would drop ' + currentMembers + ' -> ' + desiredMembers + ' members (>=50% strip); refusing (renamed group or partial LDAP?)');
        process.exit(1);
      }
    }
  }
}
const activeScimIds = new Map();
let created = 0, updated = 0, deactivated = 0, groupsSynced = 0;

for (const [extId, du] of [...desired.entries()].sort((a, b) => a[1].uid.localeCompare(b[1].uid))) {
  const ex = existingByExt.get(extId);
  if (!ex) {
    const res = await scimFetch('POST', '/Users', {
      schemas: ['urn:ietf:params:scim:schemas:core:2.0:User'],
      externalId: extId, userName: du.uid, displayName: du.display,
      name: { formatted: du.display }, emails: [{ value: du.email, type: 'work', primary: true }], active: true
    });
    created++;
    if (res.data?.id) activeScimIds.set(du.uid.toLowerCase(), res.data.id);
    continue;
  }
  activeScimIds.set(du.uid.toLowerCase(), ex.id);
  const ops = [];
  if (!ex.active) ops.push({ op: 'replace', path: 'active', value: true });
  const exUserLocal = String(ex.userName || '').split('@')[0];
  if (exUserLocal !== du.uid) ops.push({ op: 'replace', path: 'userName', value: du.uid });
  const exMail = (ex.emails?.find(e => e.primary) || ex.emails?.[0])?.value || '';
  if (exMail.toLowerCase() !== du.email.toLowerCase()) {
    ops.push({ op: 'replace', path: 'emails', value: [{ value: du.email, type: 'work', primary: true }] });
  }
  if ((ex.displayName || ex.name?.formatted || '').trim() !== du.display) {
    ops.push({ op: 'replace', path: 'displayName', value: du.display });
  }
  if (ops.length) {
    await scimFetch('PATCH', '/Users/' + encodeURIComponent(ex.id), {
      schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'], Operations: ops
    }, ex.meta?.version);
    updated++;
  }
}

for (const ex of existingUsers) {
  if (!ex.active || !ex.externalId || desired.has(ex.externalId)) continue;
  try {
    await scimFetch('DELETE', '/Users/' + encodeURIComponent(ex.id), undefined, ex.meta?.version);
    deactivated++;
  } catch (e) {
    if (e.status === 409) { skipped++; warnings.push('skipped deactivation of ' + ex.userName + ' (409)'); console.warn('[vigil-ldap-sync] skipped deactivation of', ex.userName, '(409 last_manager)'); }
    else throw e;
  }
}

const existingGroups = existingGroupsEarly;
const groupByExt = new Map(existingGroups.filter(g => g.externalId).map(g => [String(g.externalId).toLowerCase(), g]));
const tracked = Array.from(new Set([...ROLE_GROUPS, VIGIL_GROUP]));
for (const gCn of tracked) {
  const members = [];
  const group = groupMap.get(gCn.toLowerCase());
  for (const uidKey of [...(group?.members || [])].sort()) {
    const id = activeScimIds.get(uidKey);
    if (id) members.push({ value: id, display: desiredByUid.get(uidKey)?.display || group.names.get(uidKey) || uidKey });
  }
  const cur = groupByExt.get(gCn.toLowerCase());
  if (!cur) {
    if (!members.length) continue;
    await scimFetch('POST', '/Groups', {
      schemas: ['urn:ietf:params:scim:schemas:core:2.0:Group'],
      externalId: gCn, displayName: gCn, members
    });
    groupsSynced++;
  } else {
    const curIds = (cur.members || []).map(m => m.value).sort().join(',');
    const newIds = members.map(m => m.value).sort().join(',');
    if (curIds !== newIds || cur.displayName !== gCn) {
      await scimFetch('PATCH', '/Groups/' + encodeURIComponent(cur.id), {
        schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
        Operations: [{ op: 'replace', path: 'members', value: members }]
      }, cur.meta?.version);
      groupsSynced++;
    }
  }
}

const ok = warnings.length === 0 && skipped === 0;
console.log(JSON.stringify({ ok, desired: desired.size, created, updated, deactivated, groupsSynced, skipped, warnings }));
if (!ok) process.exit(1);
`;
}

/**
 * Build CronJob + Secret + ConfigMap manifests for background in-cluster LDAP->SCIM sync.
 */
export function buildVigilSyncCronJobManifests({
  namespace = 'vigil-soc',
  backendServiceName = 'vigil-backend',
  backendPort = 6987,
  ldapCfg,
  podLdapTarget,
  scimToken,
  vigilGroup = DEFAULT_VIGIL_GROUP,
  connectorId = DEFAULT_DEX_CONNECTOR_ID,
  caBundleConfigMapName = 'vigil-ca-bundle',
  schedule = '*/2 * * * *',
  image = DEFAULT_SYNC_CRON_IMAGE,
  allowMassDeactivation = false,
  backendPodLabels = { 'app.kubernetes.io/component': 'backend' },
  ldapEgressCidrs = null,
  allowWideLdapEgress = false
}) {
  if (!String(scimToken || '').trim()) {
    throw new Error('buildVigilSyncCronJobManifests: scimToken must be non-empty.');
  }
  if (ldapCfg?.bindDN && !String(ldapCfg?.bindPassword || '')) {
    throw new Error('buildVigilSyncCronJobManifests: LDAP bindDN is configured but bindPassword is empty (half-configured bind).');
  }
  // NOTE (V27): in-cluster SCIM remains http to the backend Service
  // (cluster-local DNS only; assertScimBaseUrl in the cron script
  // refuses any other http host). The backend serves no TLS on its
  // Service port today, so https here would break sync; terminating
  // TLS on the backend Service is the durable fix. The bearer token
  // is therefore visible on the cluster network — NetworkPolicy below
  // limits which pods can reach the backend port from this namespace
  // only insofar as other pods' policies allow; see STATUS.md.
  const scimBaseUrl = `http://${backendServiceName}.${namespace}.svc.cluster.local:${backendPort}/scim/v2`;

  const secretDoc = {
    apiVersion: 'v1',
    kind: 'Secret',
    metadata: {
      name: 'vigil-ldap-sync-auth',
      namespace,
      labels: { 'app.kubernetes.io/part-of': 'vigil-ldap-integration' }
    },
    type: 'Opaque',
    stringData: {
      SCIM_TOKEN: String(scimToken || ''),
      LDAP_BIND_PASSWORD: String(ldapCfg?.bindPassword || '')
    }
  };

  const scriptConfigMapDoc = {
    apiVersion: 'v1',
    kind: 'ConfigMap',
    metadata: {
      name: 'vigil-ldap-sync-script',
      namespace,
      labels: { 'app.kubernetes.io/part-of': 'vigil-ldap-integration' }
    },
    data: {
      'sync.mjs': buildInClusterSyncScriptSource()
    }
  };

  const cronJobDoc = {
    apiVersion: 'batch/v1',
    kind: 'CronJob',
    metadata: {
      name: 'vigil-ldap-sync',
      namespace,
      labels: {
        app: 'vigil-ldap-sync',
        'app.kubernetes.io/part-of': 'vigil-ldap-integration'
      }
    },
    spec: {
      schedule,
      concurrencyPolicy: 'Forbid',
      startingDeadlineSeconds: 60,
      successfulJobsHistoryLimit: 2,
      failedJobsHistoryLimit: 3,
      jobTemplate: {
        spec: {
          // V30: a hung sync must die before the next tick; with
          // Forbid concurrency and no deadline, one hang silently
          // stopped all directory sync forever.
          activeDeadlineSeconds: 110,
          backoffLimit: 1,
          template: {
            metadata: {
              labels: { app: 'vigil-ldap-sync' }
            },
            spec: {
              restartPolicy: 'OnFailure',
              automountServiceAccountToken: false,
              securityContext: {
                runAsNonRoot: true,
                runAsUser: 1000,
                runAsGroup: 1000,
                seccompProfile: { type: 'RuntimeDefault' }
              },
              containers: [
                {
                  name: 'sync',
                  image,
                  command: ['node', '/opt/sync/sync.mjs'],
                  securityContext: {
                    allowPrivilegeEscalation: false,
                    readOnlyRootFilesystem: true,
                    capabilities: { drop: ['ALL'] }
                  },
                  resources: {
                    requests: { cpu: '50m', memory: '64Mi' },
                    limits: { cpu: '500m', memory: '256Mi' }
                  },
                  env: [
                    { name: 'POD_LDAP_URI', value: podLdapTarget.uri },
                    { name: 'LDAP_BASE_DN', value: ldapCfg?.baseDN || 'dc=axonwall,dc=local' },
                    {
                      name: 'LDAP_USER_SEARCH_BASE',
                      value: ldapCfg?.userSearchBase || `ou=users,${ldapCfg?.baseDN || 'dc=axonwall,dc=local'}`
                    },
                    {
                      name: 'LDAP_GROUP_SEARCH_BASE',
                      value: ldapCfg?.groupSearchBase || `ou=groups,${ldapCfg?.baseDN || 'dc=axonwall,dc=local'}`
                    },
                    { name: 'LDAP_BIND_DN', value: ldapCfg?.bindDN || '' },
                    { name: 'VIGIL_GROUP', value: vigilGroup || DEFAULT_VIGIL_GROUP },
                    { name: 'VIGIL_SYNC_ALLOW_MASS_DEACTIVATION', value: allowMassDeactivation ? 'true' : 'false' },
                    { name: 'DEX_CONNECTOR_ID', value: connectorId || DEFAULT_DEX_CONNECTOR_ID },
                    { name: 'SCIM_BASE_URL', value: scimBaseUrl },
                    {
                      name: 'LDAP_TLS_REJECT_UNAUTHORIZED',
                      value: ldapCfg?.tlsRejectUnauthorized === false ? 'false' : 'true'
                    },
                    { name: 'LDAP_TLS_CA_FILE', value: '/etc/vigil/ca/ca.crt' },
                    {
                      name: 'SCIM_TOKEN',
                      valueFrom: { secretKeyRef: { name: 'vigil-ldap-sync-auth', key: 'SCIM_TOKEN' } }
                    },
                    {
                      name: 'LDAP_BIND_PASSWORD',
                      valueFrom: { secretKeyRef: { name: 'vigil-ldap-sync-auth', key: 'LDAP_BIND_PASSWORD' } }
                    }
                  ],
                  volumeMounts: [
                    { name: 'sync-script', mountPath: '/opt/sync', readOnly: true },
                    { name: 'ca-bundle', mountPath: '/etc/vigil/ca', readOnly: true }
                  ]
                }
              ],
              volumes: [
                { name: 'sync-script', configMap: { name: 'vigil-ldap-sync-script' } },
                { name: 'ca-bundle', configMap: { name: caBundleConfigMapName } }
              ]
            }
          }
        }
      }
    }
  };

  // V27: NetworkPolicy for the sync pod (holds SCIM token + LDAP bind
  // password): no ingress; egress only DNS, the Vigil backend Service
  // port in-namespace, and the LDAP server port.
  const networkPolicyDoc = {
    apiVersion: 'networking.k8s.io/v1',
    kind: 'NetworkPolicy',
    metadata: {
      name: 'vigil-ldap-sync',
      namespace,
      labels: { 'app.kubernetes.io/part-of': 'vigil-ldap-integration' }
    },
    spec: {
      podSelector: { matchLabels: { app: 'vigil-ldap-sync' } },
      policyTypes: ['Ingress', 'Egress'],
      ingress: [],
      egress: [
        {
          to: [{ namespaceSelector: { matchLabels: { 'kubernetes.io/metadata.name': 'kube-system' } } }],
          ports: [
            { protocol: 'UDP', port: 53 },
            { protocol: 'TCP', port: 53 }
          ]
        },
        {
          // AB-18: backend pods only, not the whole namespace.
          to: [{
            namespaceSelector: { matchLabels: { 'kubernetes.io/metadata.name': namespace } },
            podSelector: { matchLabels: backendPodLabels }
          }],
          ports: [{ protocol: 'TCP', port: Number(backendPort) || 6987 }]
        },
        ldapEgressRule(podLdapTarget, ldapEgressCidrs, { allowWideLdapEgress })
      ]
    }
  };

  return [secretDoc, scriptConfigMapDoc, cronJobDoc, networkPolicyDoc].map(d => yamlDump(d)).join('\n---\n');
}

/**
 * Configure CoreDNS inside k3s/k3d so pods resolve `<ingressHost>` to Traefik's ClusterIP.
 */
export async function ensureInClusterIngressDns({
  ingressHost,
  clusterName = 'vigilante-dev',
  provider = null,
  onLog = null
}) {
  // V26: ingressHost is interpolated into a Corefile; a newline in it
  // injected arbitrary CoreDNS directives. Validate as a hostname.
  const host = assertDnsHostname(ingressHost, 'ingressHost');
  const kubeEnv = getKubeExecutionEnv();
  const ctxArgs = await getClusterContextArgs(clusterName, provider);

  let traefikIp = '';
  for (const svcName of ['traefik', 'traefik-ingress-controller']) {
    const res = await execa(
      'kubectl',
      [...ctxArgs, 'get', 'svc', svcName, '-n', 'kube-system', '-o', 'jsonpath={.spec.clusterIP}'],
      { env: kubeEnv, reject: false }
    );
    if (res.exitCode === 0 && res.stdout.trim()) {
      traefikIp = res.stdout.trim();
      break;
    }
  }
  if (!traefikIp) {
    const labelRes = await execa(
      'kubectl',
      [
        ...ctxArgs,
        'get',
        'svc',
        '-n',
        'kube-system',
        '-l',
        'app.kubernetes.io/name=traefik',
        '-o',
        'jsonpath={.items[0].spec.clusterIP}'
      ],
      { env: kubeEnv, reject: false }
    );
    if (labelRes.exitCode === 0 && labelRes.stdout.trim()) {
      traefikIp = labelRes.stdout.trim();
    }
  }
  if (!traefikIp) {
    if (onLog) onLog('[vigil-sync] Traefik ClusterIP not found; skipping CoreDNS custom entry');
    return { updated: false, reason: 'traefik_not_found' };
  }
  if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(traefikIp) || traefikIp.split('.').some(o => Number(o) > 255)) {
    throw new Error(`Traefik ClusterIP '${traefikIp}' is not a valid IPv4 address; refusing CoreDNS write.`);
  }

  let existingData = {};
  const existingCmRes = await execa(
    'kubectl',
    [...ctxArgs, 'get', 'cm', 'coredns-custom', '-n', 'kube-system', '-o', 'json'],
    { env: kubeEnv, reject: false }
  );
  if (existingCmRes.exitCode === 0 && existingCmRes.stdout.trim()) {
    let parsed;
    try {
      parsed = JSON.parse(existingCmRes.stdout);
    } catch (err) {
      // V26: never clobber other tenants' coredns-custom keys because
      // we could not parse the existing ConfigMap.
      throw new Error(`Existing coredns-custom ConfigMap is unparseable; refusing to overwrite it: ${err.message}`);
    }
    if (parsed?.data && typeof parsed.data === 'object') {
      existingData = { ...parsed.data };
    }
  } else if (existingCmRes.exitCode !== 0) {
    // Only NotFound means "start empty". RBAC/transient read errors
    // previously clobbered every other key in coredns-custom.
    const msg = `${existingCmRes.stderr || ''} ${existingCmRes.stdout || ''}`;
    if (!/notfound|not found/i.test(msg)) {
      throw new Error(`Failed to read existing coredns-custom ConfigMap; refusing to overwrite it: ${msg.trim()}`);
    }
  }

  const keyName = `vigil-${host.replace(/[^a-zA-Z0-9.-]/g, '-')}.override`;
  const desiredBlock = `hosts {\n  ${traefikIp} ${host}\n  fallthrough\n}\n`;
  if (existingData[keyName] === desiredBlock) {
    return { updated: false, reason: 'already_current', traefikIp, keyName };
  }
  existingData[keyName] = desiredBlock;

  const cmYaml = yamlDump({
    apiVersion: 'v1',
    kind: 'ConfigMap',
    metadata: {
      name: 'coredns-custom',
      namespace: 'kube-system'
    },
    data: existingData
  });

  await safeKubectlApply(cmYaml, { clusterName, provider, ctxArgs });
  const restartRes = await execa(
    'kubectl',
    [...ctxArgs, 'rollout', 'restart', 'deployment/coredns', '-n', 'kube-system'],
    { env: kubeEnv, reject: false }
  );
  if (restartRes.exitCode !== 0) {
    throw new Error(`CoreDNS ConfigMap updated but rollout restart failed: ${(restartRes.stderr || restartRes.stdout || '').trim()}`);
  }
  const statusRes = await execa(
    'kubectl',
    [...ctxArgs, 'rollout', 'status', 'deployment/coredns', '-n', 'kube-system', '--timeout=30s'],
    { env: kubeEnv, reject: false }
  );
  if (statusRes.exitCode !== 0) {
    throw new Error(`CoreDNS rollout did not complete: ${(statusRes.stderr || statusRes.stdout || '').trim()}`);
  }
  return { updated: true, traefikIp, keyName };
}

function getLocalSyncStatePath(namespace = 'vigil-soc') {
  const safeNs = String(namespace || 'vigil-soc').replace(/[^a-zA-Z0-9._-]/g, '-');
  return path.join(getVigilanteConfigDir(), 'vigil-sync', `${safeNs}.json`);
}

async function readJsonFileSafe(filePath) {
  // Missing file is null; a corrupt/unreadable state file is an ERROR,
  // not silently "no token configured" (V32). Callers that can degrade
  // (status/cleanup) catch and report it distinctly.
  let raw;
  try {
    raw = await fs.readFile(filePath, 'utf8');
  } catch (err) {
    if (err.code === 'ENOENT') return null;
    throw new Error(`Sync state file '${filePath}' is unreadable: ${err.message}`);
  }
  try {
    return JSON.parse(raw);
  } catch (err) {
    throw new Error(`Sync state file '${filePath}' is corrupt JSON: ${err.message}`);
  }
}

async function writePrivateJsonFile(filePath, obj) {
  // V32: atomic write-temp-then-rename at 0600 from creation. The old
  // truncate-in-place left a wider-permission file world-readable
  // during the write, followed symlinks with the token, and a crash
  // mid-write corrupted the only token copy.
  const dir = path.dirname(filePath);
  await fs.mkdir(dir, { recursive: true, mode: 0o700 });
  const dirStat = await fs.lstat(dir);
  if (dirStat.isSymbolicLink()) {
    throw new Error(`Refusing to write sync state through symlinked directory '${dir}'.`);
  }
  try {
    const existing = await fs.lstat(filePath);
    if (existing.isSymbolicLink()) {
      throw new Error(`Refusing to write sync state through symlinked file '${filePath}'.`);
    }
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }
  const tmpPath = path.join(dir, `.${path.basename(filePath)}.${crypto.randomBytes(6).toString('hex')}.tmp`);
  const handle = await fs.open(tmpPath, 'wx', 0o600);
  try {
    await handle.writeFile(JSON.stringify(obj, null, 2) + '\n');
    await handle.sync();
  } finally {
    await handle.close();
  }
  await fs.rename(tmpPath, filePath);
  try {
    await fs.chmod(filePath, 0o600);
  } catch {
    // ignore chmod failure on non-posix filesystems
  }
}

function normalizeScimUsernameLocalPart(raw) {
  const s = String(raw || '').trim();
  const idx = s.indexOf('@');
  return idx >= 0 ? s.slice(0, idx) : s;
}

function extractScimPrimaryEmail(scimUser) {
  const emails = Array.isArray(scimUser?.emails) ? scimUser.emails : [];
  const primary = emails.find(e => e?.primary && String(e?.value || '').includes('@'));
  if (primary) return String(primary.value).trim();
  const anyEmail = emails.find(e => String(e?.value || '').includes('@'));
  return anyEmail ? String(anyEmail.value).trim() : '';
}

function sameStringSet(a, b) {
  const sa = Array.from(new Set(a)).sort();
  const sb = Array.from(new Set(b)).sort();
  if (sa.length !== sb.length) return false;
  return sa.every((v, idx) => v === sb[idx]);
}

function formatIfMatchHeader(etag) {
  const cleaned = String(etag || '')
    .trim()
    .replace(/^W\//i, '')
    .replace(/^"+|"+$/g, '');
  return cleaned ? `"${cleaned}"` : null;
}

async function scimRequest(fetchImpl, baseUrl, token, method, relPath, body = undefined, etag = null) {
  const url = `${assertScimBaseUrl(baseUrl)}${relPath}`;
  const headers = {
    Authorization: `Bearer ${token}`,
    Accept: 'application/scim+json, application/json'
  };
  if (body !== undefined) {
    headers['Content-Type'] = 'application/scim+json';
  }
  const ifMatch = formatIfMatchHeader(etag);
  if (ifMatch) {
    headers['If-Match'] = ifMatch;
  }

  const res = await fetchImpl(url, {
    method,
    headers,
    // V29/V30: never follow a redirect with the bearer token, and
    // never wait unboundedly.
    redirect: 'error',
    signal: AbortSignal.timeout(15000),
    body: body !== undefined ? JSON.stringify(body) : undefined
  });

  const text = await res.text();
  if (text.length > 10 * 1024 * 1024) {
    throw new Error(`SCIM ${method} ${relPath} response exceeded 10 MiB cap.`);
  }
  let parsed = null;
  if (text && text.trim()) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = null;
    }
  }

  if (!res.ok) {
    const err = new Error(
      `SCIM ${method} ${relPath} failed with HTTP ${res.status}${parsed?.detail ? `: ${parsed.detail}` : ''}`
    );
    err.statusCode = res.status;
    err.scimType = parsed?.scimType || '';
    err.detail = parsed?.detail || text;
    throw err;
  }

  return { statusCode: res.status, data: parsed };
}

async function listAllScimResources(fetchImpl, baseUrl, token, endpoint) {
  const resources = [];
  let startIndex = 1;
  const count = 200;

  while (true) {
    const { data } = await scimRequest(
      fetchImpl,
      baseUrl,
      token,
      'GET',
      `${endpoint}?startIndex=${startIndex}&count=${count}`
    );
    const page = Array.isArray(data?.Resources) ? data.Resources : [];
    resources.push(...page);
    const total = Number(data?.totalResults || 0);
    // V30: missing/zero totalResults must not truncate to page 1
    // (users beyond it were invisible: duplicate creates, groups
    // computed against a partial set). Paginate on page fullness.
    if (page.length === 0 || page.length < count || (total > 0 && resources.length >= total)) {
      break;
    }
    if (resources.length > 200000) {
      throw new Error('SCIM list exceeded 200000 resources; aborting.');
    }
    startIndex += page.length;
  }
  return resources;
}

/**
 * Pure SCIM 2.0 reconciler synchronizing active unlocked LDAP users in `vigilGroup`
 * and Vigil role groups against Vigil SOC's SCIM API.
 */
export async function reconcileLdapUsersToVigilScim({
  scimBaseUrl,
  scimToken,
  baseDN = 'dc=axonwall,dc=local',
  ldapUsers = [],
  ldapGroups = {},
  vigilGroup = DEFAULT_VIGIL_GROUP,
  connectorId = DEFAULT_DEX_CONNECTOR_ID,
  dryRun = false,
  forceMassDeactivation = false,
  previousDesiredCount = null,
  fetchImpl = globalThis.fetch
}) {
  if (!scimBaseUrl) throw new Error('scimBaseUrl is required');
  assertScimBaseUrl(scimBaseUrl);
  if (!scimToken) throw new Error('scimToken is required');
  if (typeof fetchImpl !== 'function') throw new Error('fetch implementation is required');

  const desiredByExternal = new Map();
  const desiredByUsername = new Map();

  for (const user of ldapUsers || []) {
    const username = String(user?.username || '').trim();
    if (!username || user?.locked || user?.passwordLocked) continue;
    const groups = Array.isArray(user?.groups) ? user.groups : [];
    const inVigil =
      Boolean(user?.inVigilGroup) ||
      groups.some(g => String(g || '').trim().toLowerCase() === vigilGroup.toLowerCase());
    if (!inVigil) continue;

    const externalId = encodeDexSubject(username, connectorId);
    // V31: duplicate usernames (case-insensitive) must not silently
    // overwrite each other and inherit the other's groups/roles.
    if (desiredByUsername.has(username.toLowerCase()) || desiredByExternal.has(externalId)) {
      throw new Error(`Duplicate LDAP username '${username}' in sync input; refusing ambiguous sync.`);
    }
    const email = deriveUserEmail(username, user.email, baseDN);
    const displayName = String(user.displayName || '').trim() || username;
    const entry = { username, externalId, email, displayName, groups };
    desiredByExternal.set(externalId, entry);
    desiredByUsername.set(username.toLowerCase(), entry);
  }

  const summary = {
    ok: true,
    desiredUsers: desiredByExternal.size,
    created: 0,
    reactivated: 0,
    updated: 0,
    deactivated: 0,
    groupsSynced: 0,
    skipped: 0,
    dryRun: Boolean(dryRun),
    warnings: [],
    actions: []
  };

  const existingUsers = await listAllScimResources(fetchImpl, scimBaseUrl, scimToken, '/Users');
  const existingByExternal = new Map();
  for (const eu of existingUsers) {
    if (eu?.externalId) {
      if (existingByExternal.has(eu.externalId)) {
        summary.warnings.push(`duplicate SCIM user sharing externalId (${eu.userName || eu.id}); keeping first`);
        summary.skipped++;
      } else {
        existingByExternal.set(eu.externalId, eu);
      }
    }
  }

  // Fetch groups BEFORE any write so guards can refuse the whole run
  // (previously users were already deactivated when group listing
  // failed or a group was about to be emptied).
  let existingGroups = [];
  try {
    existingGroups = await listAllScimResources(fetchImpl, scimBaseUrl, scimToken, '/Groups');
  } catch (err) {
    summary.warnings.push(`failed to list SCIM groups: ${err.message}`);
    summary.ok = false;
    return summary;
  }
  const scimGroupByExternal = new Map();
  for (const sg of existingGroups) {
    if (sg?.externalId) scimGroupByExternal.set(String(sg.externalId).toLowerCase(), sg);
  }
  const trackedGroups = Array.from(
    new Set([...DEFAULT_VIGIL_GROUP_ROLES.map(r => r.group), vigilGroup].filter(Boolean))
  );
  // Desired group membership: LDAP group map (case-insensitive keys)
  // merged with each desired user's own groups (memberOf) — parity
  // with the cron reconciler (V24).
  const ldapGroupsCi = new Map();
  for (const [cn, members] of Object.entries(ldapGroups || {})) {
    ldapGroupsCi.set(String(cn).toLowerCase(), Array.isArray(members) ? members : []);
  }
  const desiredGroupMembers = new Map(); // lowerCn -> Set<lowerUsername>
  for (const groupCn of trackedGroups) {
    const set = new Set();
    for (const uname of ldapGroupsCi.get(groupCn.toLowerCase()) || []) {
      if (desiredByUsername.has(String(uname).toLowerCase())) set.add(String(uname).toLowerCase());
    }
    desiredGroupMembers.set(groupCn.toLowerCase(), set);
  }
  for (const du of desiredByExternal.values()) {
    desiredGroupMembers.get(vigilGroup.toLowerCase())?.add(du.username.toLowerCase());
    for (const g of du.groups || []) {
      const set = desiredGroupMembers.get(String(g).trim().toLowerCase());
      if (set) set.add(du.username.toLowerCase());
    }
  }

  // V18 guards, before any write. Dry-run reports instead of throwing
  // so an operator can inspect what would happen.
  const managedActive = existingUsers.filter(eu => eu?.active && eu?.externalId);
  const toDeactivate = managedActive.filter(eu => !desiredByExternal.has(eu.externalId)).length;
  try {
    assertNotMassDeactivation({
      desiredCount: desiredByExternal.size,
      existingActiveManaged: managedActive.length,
      toDeactivateCount: toDeactivate,
      previousDesiredCount,
      force: forceMassDeactivation
    });
    if (!forceMassDeactivation) {
      for (const groupCn of trackedGroups) {
        const cur = scimGroupByExternal.get(groupCn.toLowerCase());
        const desiredMembers = desiredGroupMembers.get(groupCn.toLowerCase());
        assertNotGroupStrip({
          groupCn,
          currentCount: (cur?.members || []).length,
          desiredCount: desiredMembers ? desiredMembers.size : 0
        });
      }
    }
  } catch (err) {
    if (!dryRun) throw err;
    summary.warnings.push(`dry-run guard: ${err.message}`);
  }

  const activeUserIdByUsername = new Map();
  const sortedDesired = Array.from(desiredByExternal.values()).sort((a, b) =>
    a.username.localeCompare(b.username)
  );

  for (const du of sortedDesired) {
    const existing = existingByExternal.get(du.externalId);
    if (!existing) {
      const payload = {
        schemas: [SCIM_SCHEMA_USER],
        externalId: du.externalId,
        userName: du.username,
        displayName: du.displayName,
        name: { formatted: du.displayName },
        emails: [{ value: du.email, type: 'work', primary: true }],
        active: true
      };
      if (dryRun) {
        summary.created++;
        summary.actions.push({ op: 'create_or_reactivate_user', username: du.username, externalId: du.externalId });
        activeUserIdByUsername.set(du.username.toLowerCase(), `dry-${du.username}`);
        continue;
      }
      try {
        const res = await scimRequest(fetchImpl, scimBaseUrl, scimToken, 'POST', '/Users', payload);
        if (res.statusCode === 201) summary.created++;
        else summary.reactivated++;
        if (res.data?.id) {
          activeUserIdByUsername.set(du.username.toLowerCase(), res.data.id);
        }
      } catch (err) {
        summary.skipped++;
        summary.warnings.push(`user ${du.username} create failed: ${err.message}`);
      }
      continue;
    }

    activeUserIdByUsername.set(du.username.toLowerCase(), existing.id);

    const ops = [];
    if (!existing.active) {
      ops.push({ op: 'replace', path: 'active', value: true });
    }
    if (normalizeScimUsernameLocalPart(existing.userName).toLowerCase() !== du.username.toLowerCase()) {
      ops.push({ op: 'replace', path: 'userName', value: du.username });
    }
    if (extractScimPrimaryEmail(existing).toLowerCase() !== du.email.toLowerCase()) {
      ops.push({
        op: 'replace',
        path: 'emails',
        value: [{ value: du.email, type: 'work', primary: true }]
      });
    }
    const curDisplay = String(existing.displayName || existing.name?.formatted || '').trim();
    if (curDisplay !== du.displayName) {
      ops.push({ op: 'replace', path: 'displayName', value: du.displayName });
    }

    if (ops.length > 0) {
      if (dryRun) {
        summary.updated++;
        summary.actions.push({ op: 'patch_user', username: du.username, paths: ops.map(o => o.path) });
        continue;
      }
      try {
        await scimRequest(
          fetchImpl,
          scimBaseUrl,
          scimToken,
          'PATCH',
          `/Users/${encodeURIComponent(existing.id)}`,
          { schemas: [SCIM_SCHEMA_PATCH_OP], Operations: ops },
          existing.meta?.version
        );
        summary.updated++;
      } catch (err) {
        summary.skipped++;
        summary.warnings.push(`user ${du.username} update failed: ${err.message}`);
      }
    }
  }

  for (const eu of existingUsers) {
    if (!eu?.active || !eu?.externalId) continue;
    if (desiredByExternal.has(eu.externalId)) continue;
    if (dryRun) {
      summary.deactivated++;
      summary.actions.push({ op: 'deactivate_user', userName: eu.userName, id: eu.id });
      continue;
    }
    try {
      await scimRequest(
        fetchImpl,
        scimBaseUrl,
        scimToken,
        'DELETE',
        `/Users/${encodeURIComponent(eu.id)}`,
        undefined,
        eu.meta?.version
      );
      summary.deactivated++;
    } catch (err) {
      summary.skipped++;
      summary.warnings.push(`deactivate user ${eu.userName || eu.id}: ${err.message}`);
    }
  }

  for (const groupCn of trackedGroups) {
    const seenIds = new Set();
    const desiredIds = [];
    const membersPayload = [];

    for (const unameKey of desiredGroupMembers.get(groupCn.toLowerCase()) || []) {
      const scimId = activeUserIdByUsername.get(unameKey);
      if (scimId && !seenIds.has(scimId)) {
        seenIds.add(scimId);
        desiredIds.push(scimId);
        membersPayload.push({
          value: scimId,
          display: desiredByUsername.get(unameKey)?.displayName || unameKey
        });
      }
    }
    membersPayload.sort((a, b) => a.value.localeCompare(b.value));

    const existingGrp = scimGroupByExternal.get(groupCn.toLowerCase());
    if (!existingGrp) {
      if (desiredIds.length === 0) continue;
      if (dryRun) {
        summary.groupsSynced++;
        summary.actions.push({ op: 'create_group', group: groupCn, members: desiredIds });
        continue;
      }
      try {
        await scimRequest(fetchImpl, scimBaseUrl, scimToken, 'POST', '/Groups', {
          schemas: [SCIM_SCHEMA_GROUP],
          externalId: groupCn,
          displayName: groupCn,
          members: membersPayload
        });
        summary.groupsSynced++;
      } catch (err) {
        summary.skipped++;
        summary.warnings.push(`group ${groupCn} create failed: ${err.message}`);
      }
      continue;
    }

    const curIds = (existingGrp.members || []).map(m => m?.value).filter(Boolean);
    if (sameStringSet(curIds, desiredIds) && existingGrp.displayName === groupCn) {
      continue;
    }

    const ops = [];
    if (existingGrp.displayName !== groupCn) {
      ops.push({ op: 'replace', path: 'displayName', value: groupCn });
    }
    if (!sameStringSet(curIds, desiredIds)) {
      ops.push({ op: 'replace', path: 'members', value: membersPayload });
    }
    if (dryRun) {
      summary.groupsSynced++;
      summary.actions.push({ op: 'patch_group', group: groupCn, members: desiredIds });
      continue;
    }
    try {
      await scimRequest(
        fetchImpl,
        scimBaseUrl,
        scimToken,
        'PATCH',
        `/Groups/${encodeURIComponent(existingGrp.id)}`,
        { schemas: [SCIM_SCHEMA_PATCH_OP], Operations: ops },
        existingGrp.meta?.version
      );
      summary.groupsSynced++;
    } catch (err) {
      summary.skipped++;
      summary.warnings.push(`group ${groupCn} update failed: ${err.message}`);
    }
  }

  summary.ok = summary.warnings.length === 0 && summary.skipped === 0;
  return summary;
}

async function readK8sSecretKey({ namespace, secretName, key, clusterName, provider = null }) {
  const kubeEnv = getKubeExecutionEnv();
  const ctxArgs = await getClusterContextArgs(clusterName, provider);
  const res = await execa(
    'kubectl',
    [...ctxArgs, 'get', 'secret', secretName, '-n', namespace, '-o', `jsonpath={.data.${key}}`],
    { env: kubeEnv, reject: false }
  );
  if (res.exitCode !== 0 || !res.stdout.trim()) return null;
  return Buffer.from(res.stdout.trim(), 'base64').toString('utf8');
}

function generateSecretToken(bytes = 24) {
  return crypto.randomBytes(bytes).toString('base64url');
}

function generateRecoveryCodes(count = 8) {
  const codes = [];
  for (let i = 0; i < count; i++) {
    codes.push(crypto.randomBytes(6).toString('hex'));
  }
  return codes;
}

async function persistSyncConfigs({
  namespace,
  releaseName,
  domain,
  ingressHost,
  scimToken,
  ldapCfg,
  caBundleFilePath = null,
  lastSummary = null
}) {
  const localPath = getLocalSyncStatePath(namespace);
  const now = new Date().toISOString();
  const backendSvc = resolveVigilBackendServiceName(releaseName);
  const ingressScimUrl = ingressHost ? `https://${ingressHost}/scim/v2` : '';
  const clusterScimUrl = `http://${backendSvc}.${namespace}.svc.cluster.local:6987/scim/v2`;

  // V32: merge with existing state instead of clobbering it —
  // bootstrap used to drop lastSummary/lastSyncAt, and concurrent
  // writers lost each other's fields.
  const existingLocal = await readJsonFileSafe(localPath).catch(() => null);
  const stateDoc = {
    ...(existingLocal || {}),
    enabled: true,
    namespace,
    releaseName,
    domain: domain || deriveDomainFromBaseDn(ldapCfg?.baseDN),
    ingressHost: ingressHost || '',
    scimBaseUrl: ingressScimUrl || clusterScimUrl,
    fallbackUrl: clusterScimUrl,
    scimToken: scimToken || '',
    dexConnectorId: DEFAULT_DEX_CONNECTOR_ID,
    vigilGroup: ldapCfg?.vigilGroup || DEFAULT_VIGIL_GROUP,
    updatedAt: now,
    ...(lastSummary
      ? { lastSyncAt: now, lastSummary }
      : existingLocal?.lastSummary
        ? { lastSyncAt: existingLocal.lastSyncAt || null, lastSummary: existingLocal.lastSummary }
        : {})
  };

  await writePrivateJsonFile(localPath, stateDoc);

  // Also mirror into Axonwall daemon state path if directory exists or parent is writable
  try {
    const axonDir = path.dirname(DEFAULT_AXONWALL_SCIM_CONFIG_PATH);
    if (fsSync.existsSync(axonDir) || fsSync.existsSync('/var/lib/axonwall')) {
      const existingAxon = await readJsonFileSafe(DEFAULT_AXONWALL_SCIM_CONFIG_PATH).catch(() => null);
      const axonDoc = {
        ...(existingAxon || {}),
        enabled: true,
        scimBaseUrl: ingressScimUrl || 'https://127.0.0.1/scim/v2',
        // V27: no plain-http fallback carrying the bearer token.
        fallbackUrl: clusterScimUrl,
        scimToken: scimToken || '',
        dexConnectorId: DEFAULT_DEX_CONNECTOR_ID,
        vigilGroup: ldapCfg?.vigilGroup || DEFAULT_VIGIL_GROUP,
        domain: domain || deriveDomainFromBaseDn(ldapCfg?.baseDN),
        namespace,
        ...(caBundleFilePath ? { caFile: caBundleFilePath } : {}),
        ...(ingressHost ? { hostHeader: ingressHost } : {}),
        updatedAt: now
      };
      await writePrivateJsonFile(DEFAULT_AXONWALL_SCIM_CONFIG_PATH, axonDoc);
    }
  } catch {
    // Non-Axonwall host or non-root user: keep user config dir copy only
  }

  return localPath;
}

/**
 * Wait for Dex & Vigil backend deployments, then configure Vigil's OIDC (`auth.sso`),
 * break-glass admin, and SCIM `directory-sync` service token via stdin JSON.
 */
export async function bootstrapVigilSsoAndScim({
  namespace = 'vigil-soc',
  releaseName = 'vigil',
  ingressHost,
  domain = null,
  clusterName = 'vigilante-dev',
  provider = null,
  clientId = DEFAULT_DEX_CLIENT_ID,
  vigilGroup = DEFAULT_VIGIL_GROUP,
  defaultRoleId = 'role-analyst',
  requireSso = false,
  forceRemint = false,
  onLog = null
}) {
  if (!ingressHost) throw new Error('ingressHost is required for Vigil SSO bootstrap');
  assertDnsHostname(ingressHost, 'ingressHost');

  const kubeEnv = getKubeExecutionEnv();
  const ctxArgs = await getClusterContextArgs(clusterName, provider);
  const backendDeploy = resolveVigilBackendServiceName(releaseName);
  const ldapCfg = resolveVigilanteLdapConfig();
  if (Boolean(ldapCfg.bindDN) !== Boolean(ldapCfg.bindPassword)) {
    throw new Error('LDAP bindDN and bindPassword must be configured together (half-configured bind).');
  }

  if (onLog) onLog(`[vigil-sync] Waiting for Dex and Vigil backend (${backendDeploy}) readiness...`);
  const dexRollout = await execa(
    'kubectl',
    [...ctxArgs, 'rollout', 'status', 'deployment/vigil-dex', '-n', namespace, '--timeout=120s'],
    { env: kubeEnv, reject: false }
  );
  // V21: Dex rollout failure was ignored and bootstrap reported
  // success with SSO entirely broken.
  if (dexRollout.exitCode !== 0) {
    throw new Error(`Dex deployment rollout failed in namespace '${namespace}': ${(dexRollout.stderr || dexRollout.stdout || '').trim()}`);
  }
  await execa(
    'kubectl',
    [...ctxArgs, 'rollout', 'status', `deployment/${backendDeploy}`, '-n', namespace, '--timeout=180s'],
    { env: kubeEnv }
  );

  const existingScimToken = forceRemint
    ? null
    : await readK8sSecretKey({
        namespace,
        secretName: 'vigil-ldap-sync-auth',
        key: 'SCIM_TOKEN',
        clusterName,
        provider
      });

  const existingBgPass = await readK8sSecretKey({
    namespace,
    secretName: 'vigil-breakglass-admin',
    key: 'password',
    clusterName,
    provider
  });

  const bgPassword = existingBgPass || generateSecretToken(24);
  const bgRecoveryCodes = generateRecoveryCodes(8);

  const trackedRoles = [
    ...DEFAULT_VIGIL_GROUP_ROLES.filter(r => r.group !== vigilGroup),
    { group: vigilGroup || DEFAULT_VIGIL_GROUP, role_id: defaultRoleId }
  ];

  const payload = {
    discoveryUrl: `https://${ingressHost}/dex/.well-known/openid-configuration`,
    issuer: `https://${ingressHost}/dex`,
    clientId,
    groupRoles: trackedRoles,
    defaultRoleId,
    requireSso,
    breakGlassUsername: 'vigil-breakglass',
    breakGlassPassword: bgPassword,
    breakGlassRecoveryCodes: bgRecoveryCodes,
    forceRemint: forceRemint || !existingScimToken
  };

  const execRes = await execa(
    'kubectl',
    [
      ...ctxArgs,
      'exec',
      '-i',
      '-n',
      namespace,
      `deployment/${backendDeploy}`,
      '-c',
      'backend',
      '--',
      'python',
      '-c',
      BOOTSTRAP_PYTHON_SCRIPT
    ],
    {
      env: kubeEnv,
      input: JSON.stringify(payload)
    }
  );

  const lines = execRes.stdout.trim().split('\n').filter(Boolean);
  const parsed = JSON.parse(lines[lines.length - 1]);
  if (parsed.ok === false) {
    throw new Error(`Vigil SSO/SCIM bootstrap failed: ${parsed.error || 'unknown error'}`);
  }
  // V21 defense-in-depth: verify issuer + discovery on the JS side too.
  if (parsed.discoverWarning) {
    throw new Error(`Vigil SSO discovery failed: ${parsed.discoverWarning}`);
  }
  const expectedIssuer = `https://${ingressHost}/dex`;
  if (String(parsed.issuer || '').replace(/\/+$/, '') !== expectedIssuer) {
    throw new Error(`Vigil SSO issuer mismatch: bootstrap returned '${parsed.issuer}', expected '${expectedIssuer}'.`);
  }
  const scimToken = parsed.scimToken || existingScimToken;
  if (!scimToken) {
    throw new Error('Vigil SSO/SCIM bootstrap completed without returning or preserving a SCIM token');
  }

  // V22: only write the break-glass Secret with values Python confirms
  // it actually set. Writing generated-but-unapplied credentials made
  // the operator's recovery record non-working.
  const bgPasswordSet = Boolean(parsed.breakGlassPasswordSet);
  const bgCodesSet = Boolean(parsed.breakGlassRecoveryCodesSet);
  if (bgPasswordSet !== bgCodesSet) {
    throw new Error(
      'Break-glass credential desync: only one of password/recovery codes was set by bootstrap; ' +
      'refusing to write a Secret that does not match the account. Reset break-glass credentials deliberately in Vigil.'
    );
  }
  if (!bgPasswordSet && !existingBgPass) {
    throw new Error(
      'Break-glass account already has credentials but no vigil-breakglass-admin Secret exists; ' +
      'the recovery record cannot be reconstructed. Reset break-glass credentials deliberately in Vigil.'
    );
  }
  if (bgPasswordSet && bgCodesSet) {
    const bgSecretYaml = yamlDump({
      apiVersion: 'v1',
      kind: 'Secret',
      metadata: {
        name: 'vigil-breakglass-admin',
        namespace,
        labels: { 'app.kubernetes.io/part-of': 'vigil-ldap-integration' }
      },
      type: 'Opaque',
      stringData: {
        username: 'vigil-breakglass',
        password: bgPassword,
        recoveryCodes: bgRecoveryCodes.join('\n')
      }
    });
    await safeKubectlApply(bgSecretYaml, { clusterName, provider, ctxArgs });
  }

  await persistSyncConfigs({
    namespace,
    releaseName,
    domain,
    ingressHost,
    scimToken,
    ldapCfg
  });

  // V25: update the in-cluster sync Secret with the (possibly reminted)
  // token. Previously only finalize reapplied CronJob manifests, so a
  // standalone --remint left cron + manual sync using the revoked
  // token forever. Preserve the existing bind password if the resolved
  // config has none.
  const existingBindPw = ldapCfg?.bindPassword
    ? null
    : await readK8sSecretKey({
        namespace,
        secretName: 'vigil-ldap-sync-auth',
        key: 'LDAP_BIND_PASSWORD',
        clusterName,
        provider
      });
  const syncSecretYaml = yamlDump({
    apiVersion: 'v1',
    kind: 'Secret',
    metadata: {
      name: 'vigil-ldap-sync-auth',
      namespace,
      labels: { 'app.kubernetes.io/part-of': 'vigil-ldap-integration' }
    },
    type: 'Opaque',
    stringData: {
      SCIM_TOKEN: String(scimToken),
      LDAP_BIND_PASSWORD: String(ldapCfg?.bindPassword || existingBindPw || '')
    }
  });
  await safeKubectlApply(syncSecretYaml, { clusterName, provider, ctxArgs });

  if (onLog) {
    onLog(`[vigil-sync] Configured Vigil SSO issuer ${parsed.issuer} and SCIM directory sync.`);
  }

  return {
    ...parsed,
    ok: true,
    scimToken
  };
}

async function openBackendPortForward({ namespace, backendServiceName, backendPort = 6987, clusterName, provider = null }) {
  const kubeEnv = getKubeExecutionEnv();
  const ctxArgs = await getClusterContextArgs(clusterName, provider);
  const proc = execa(
    'kubectl',
    [...ctxArgs, 'port-forward', `svc/${backendServiceName}`, `0:${backendPort}`, '-n', namespace],
    { env: kubeEnv, buffer: false }
  );

  const localPort = await new Promise((resolve, reject) => {
    const timeout = setTimeout(() => {
      proc.kill('SIGTERM');
      reject(new Error(`Timed out waiting for kubectl port-forward to svc/${backendServiceName}`));
    }, 10000);

    let collected = '';
    const onData = (chunk) => {
      collected += chunk.toString('utf8');
      const m = /Forwarding from (?:127\.0\.0\.1|\[::1\]):(\d+)\s+->/i.exec(collected);
      if (m) {
        clearTimeout(timeout);
        resolve(Number(m[1]));
      }
    };
    proc.stdout?.on('data', onData);
    proc.stderr?.on('data', onData);
    proc.once('exit', (code) => {
      clearTimeout(timeout);
      reject(new Error(`kubectl port-forward exited prematurely (code ${code}): ${collected.trim()}`));
    });
  });

  return {
    baseUrl: `http://127.0.0.1:${localPort}/scim/v2`,
    close: async () => {
      try {
        proc.kill('SIGTERM');
        await Promise.race([
          proc.catch(() => {}),
          new Promise(r => setTimeout(r, 1500))
        ]);
      } catch {
        // ignore cleanup error
      }
    }
  };
}

/**
 * Reconcile OpenLDAP `vigil` group members to Vigil SOC over SCIM 2.0.
 */
export async function syncLdapGroupToVigilSoc({
  namespace = 'vigil-soc',
  releaseName = 'vigil',
  clusterName = 'vigilante-dev',
  provider = null,
  dryRun = false,
  scimBaseUrl = null,
  scimToken = null,
  ldapOverrides = {},
  forceMassDeactivation = false,
  onLog = null,
  fetchImpl = globalThis.fetch
} = {}) {
  if (scimBaseUrl) assertScimBaseUrl(scimBaseUrl);
  const ldapRes = await listLdapUsersForVigilSync(ldapOverrides);
  if (!ldapRes.ok) {
    throw new Error(ldapRes.error || `OpenLDAP query failed (${ldapRes.code})`);
  }
  // V18: vigilGroupFound was computed but never enforced — a renamed
  // vigil group produced an empty desired set and mass deactivation.
  if (!ldapRes.vigilGroupFound && !forceMassDeactivation) {
    throw new Error(
      `Vigil group '${ldapRes.vigilGroup}' not found in LDAP; refusing to sync (desired set would be empty). ` +
      'Fix the group/config, or pass forceMassDeactivation to proceed deliberately.'
    );
  }

  const savedLocal = await readJsonFileSafe(getLocalSyncStatePath(namespace));
  const savedAxon = await readJsonFileSafe(DEFAULT_AXONWALL_SCIM_CONFIG_PATH);

  const secretToken = scimToken
    ? null
    : await readK8sSecretKey({
        namespace,
        secretName: 'vigil-ldap-sync-auth',
        key: 'SCIM_TOKEN',
        clusterName,
        provider
      });
  const stateToken = savedLocal?.scimToken || savedAxon?.scimToken || null;
  const token = scimToken || secretToken || stateToken;

  if (!token) {
    throw new Error(`SCIM token not found for namespace '${namespace}'. Run vigil bootstrap first.`);
  }

  let effectiveBaseUrl = scimBaseUrl;
  let pf = null;

  try {
    if (!effectiveBaseUrl) {
      const backendSvc = resolveVigilBackendServiceName(releaseName);
      if (onLog) onLog(`[vigil-sync] Opening temporary port-forward to svc/${backendSvc} in '${namespace}'...`);
      pf = await openBackendPortForward({
        namespace,
        backendServiceName: backendSvc,
        clusterName,
        provider
      });
      effectiveBaseUrl = pf.baseUrl;
    }

    const runReconcile = (tok) => reconcileLdapUsersToVigilScim({
      scimBaseUrl: effectiveBaseUrl,
      scimToken: tok,
      baseDN: ldapRes.baseDN,
      ldapUsers: ldapRes.users,
      ldapGroups: ldapRes.groups,
      vigilGroup: ldapRes.vigilGroup,
      connectorId: DEFAULT_DEX_CONNECTOR_ID,
      dryRun,
      forceMassDeactivation,
      // FG-11 ratchet baseline from the last successful local sync.
      previousDesiredCount: savedLocal?.lastSummary?.desiredUsers ?? null,
      fetchImpl
    });
    let summary;
    try {
      summary = await runReconcile(token);
    } catch (err) {
      // V25: if the cluster Secret token is stale (401/403) and the
      // state file holds a different token, retry once with it.
      const status = err.statusCode || err.status;
      if ((status === 401 || status === 403) && !scimToken && stateToken && stateToken !== token) {
        if (onLog) onLog('[vigil-sync] Cluster Secret SCIM token rejected; retrying with state-file token.');
        summary = await runReconcile(stateToken);
      } else {
        throw err;
      }
    }

    if (!dryRun && savedLocal) {
      await writePrivateJsonFile(getLocalSyncStatePath(namespace), {
        ...savedLocal,
        lastSyncAt: new Date().toISOString(),
        lastSummary: summary
      });
    }

    if (onLog) {
      onLog(
        `[vigil-sync] ${dryRun ? '[dry-run] ' : ''}desired=${summary.desiredUsers} created=${summary.created} reactivated=${summary.reactivated} updated=${summary.updated} deactivated=${summary.deactivated} groupsSynced=${summary.groupsSynced} skipped=${summary.skipped} warnings=${summary.warnings.length}`
      );
      for (const w of summary.warnings) onLog(`[vigil-sync] warning: ${w}`);
    }

    // V23: ok reflects partial failure, not unconditional success.
    return {
      namespace,
      releaseName,
      vigilGroup: ldapRes.vigilGroup,
      ...summary,
      ok: summary.ok !== false && summary.warnings.length === 0 && summary.skipped === 0
    };
  } finally {
    if (pf) await pf.close();
  }
}

/**
 * Report LDAP configuration, Dex/CronJob cluster health, vigil-group membership, and last sync summary.
 */
export async function getVigilLdapSyncStatus({
  namespace = 'vigil-soc',
  releaseName = 'vigil',
  clusterName = 'vigilante-dev',
  provider = null,
  ldapOverrides = {}
} = {}) {
  const ldapCfg = resolveVigilanteLdapConfig(ldapOverrides);
  // V31: report state-file errors distinctly instead of swallowing
  // them into indistinguishable false/not-found.
  let localState = null;
  let axonState = null;
  let stateError = null;
  try { localState = await readJsonFileSafe(getLocalSyncStatePath(namespace)); } catch (err) { stateError = err.message; }
  try { axonState = await readJsonFileSafe(DEFAULT_AXONWALL_SCIM_CONFIG_PATH); } catch (err) { stateError = stateError || err.message; }

  let ldapUsers = null;
  let ldapError = null;
  if (ldapCfg.enabled) {
    try {
      ldapUsers = await listLdapUsersForVigilSync(ldapOverrides);
      if (ldapUsers && !ldapUsers.ok) {
        ldapError = ldapUsers.error || ldapUsers.code || 'LDAP query failed';
        ldapUsers = null;
      }
    } catch (err) {
      ldapError = err.message;
      ldapUsers = null;
    }
  }

  let dexReady = false;
  let cronJobPresent = false;
  let secretConfigured = false;
  let clusterError = null;
  try {
    const kubeEnv = getKubeExecutionEnv();
    const ctxArgs = await getClusterContextArgs(clusterName, provider);
    const [dexRes, cronRes, secRes] = await Promise.all([
      execa(
        'kubectl',
        [...ctxArgs, 'get', 'deploy', 'vigil-dex', '-n', namespace, '-o', 'jsonpath={.status.readyReplicas}'],
        { env: kubeEnv, reject: false }
      ),
      execa(
        'kubectl',
        [...ctxArgs, 'get', 'cronjob', 'vigil-ldap-sync', '-n', namespace],
        { env: kubeEnv, reject: false }
      ),
      execa(
        'kubectl',
        [...ctxArgs, 'get', 'secret', 'vigil-ldap-sync-auth', '-n', namespace],
        { env: kubeEnv, reject: false }
      )
    ]);
    dexReady = dexRes.exitCode === 0 && Number(dexRes.stdout.trim() || 0) >= 1;
    cronJobPresent = cronRes.exitCode === 0;
    secretConfigured = secRes.exitCode === 0;
  } catch (err) {
    // Cluster may not be running yet — say so, distinctly.
    clusterError = err.message;
  }

  return {
    ldapEnabled: ldapCfg.enabled,
    vigilGroup: ldapCfg.vigilGroup,
    namespace,
    releaseName,
    // V31: configured means the cluster Secret for THIS namespace
    // exists. A stale token file (possibly for another namespace)
    // no longer reports configured:true on its own.
    configured: Boolean(secretConfigured),
    stateTokenPresent: Boolean(
      (localState?.scimToken && (!localState.namespace || localState.namespace === namespace)) ||
      (axonState?.scimToken && (!axonState.namespace || axonState.namespace === namespace))
    ),
    ldapError,
    clusterError,
    stateError,
    dexReady,
    cronJobPresent,
    vigilGroupFound: Boolean(ldapUsers?.vigilGroupFound),
    vigilMemberCount: ldapUsers?.vigilMembers?.length || 0,
    vigilMembers: ldapUsers?.vigilMembers || [],
    lastSyncAt: localState?.lastSyncAt || null,
    lastSummary: localState?.lastSummary || null,
    scimConfigPath: fsSync.existsSync(DEFAULT_AXONWALL_SCIM_CONFIG_PATH)
      ? DEFAULT_AXONWALL_SCIM_CONFIG_PATH
      : getLocalSyncStatePath(namespace)
  };
}

/**
 * Prepare cluster prerequisites before `helm upgrade --install` for Vigil + OpenLDAP:
 * CA bundle ConfigMap, in-cluster CoreDNS ingress entry, Dex manifests, and temporary Helm values file.
 */
export async function prepareVigilSocLdapPreHelm({
  namespace = 'vigil-soc',
  releaseName = 'vigil',
  ingressHost,
  tlsSecretName,
  certPath = null,
  clusterName = 'vigilante-dev',
  provider = null,
  onLog = null,
  ldapOverrides = {},
  allowMkcertRoot = false,
  allowWideLdapEgress = false
}) {
  const ldapCfg = resolveVigilanteLdapConfig(ldapOverrides);
  if (!ldapCfg.enabled) {
    return { enabled: false, helmValuesFile: null, cleanup: async () => {} };
  }
  assertDnsHostname(ingressHost, 'ingressHost');

  if (onLog) {
    let ldapTargetLabel = 'configured LDAP server';
    try {
      const t = parseLdapTarget(ldapCfg.uri);
      ldapTargetLabel = `${t.isTls ? 'ldaps' : 'ldap'}://${t.host}:${t.port}`;
    } catch { /* validation below / in target resolution will surface */ }
    onLog(`[vigil-sync] OpenLDAP enabled (${ldapTargetLabel}); preparing Dex OIDC + CA bundle for '${ingressHost}'...`);
  }
  // AB-18 fail-fast: resolve the pod LDAP target and its egress
  // narrowing BEFORE any cluster writes, so an unresolvable hostname
  // refuses here instead of after namespace/CA/DNS side effects.
  const podLdapTarget = resolvePodReachableLdapTarget(ldapCfg, provider);
  const ldapEgressCidrs = await resolveLdapEgressCidrs(podLdapTarget);
  const wideEgressOptIn = ldapWideEgressOptedIn(allowWideLdapEgress);
  if (!ldapEgressCidrs && !wideEgressOptIn) {
    throw wideLdapEgressError(podLdapTarget.host);
  }
  if (!ldapEgressCidrs && onLog) {
    onLog('[vigil-sync] WARNING: LDAP target host could not be resolved to an IP; Dex/sync NetworkPolicy egress stays 0.0.0.0/0 on the LDAP port (explicit wide-egress opt-in). Set a podUri with an IP to narrow it.');
  }

  await ensureNamespace(namespace, { clusterName, provider, requireContext: true });

  const caBundlePem = await buildCombinedCaBundlePem({
    certPath,
    extraCaFiles: ldapCfg.tlsCaFile ? [ldapCfg.tlsCaFile] : [],
    includeMkcertRoot: allowMkcertRoot
  });
  if (!caBundlePem.trim()) {
    throw new Error('CA bundle is empty; refusing to deploy Dex/SSO without TLS trust anchors.');
  }
  await safeKubectlApply(
    buildVigilCaBundleConfigMapYaml({ namespace, caBundlePem }),
    { clusterName, provider, requireContext: true }
  );

  const ingressDns = await ensureInClusterIngressDns({ ingressHost, clusterName, provider, onLog });
  if (!ingressDns.updated && ingressDns.reason === 'traefik_not_found' && onLog) {
    onLog('[vigil-sync] WARNING: in-cluster ingress DNS not configured (Traefik not found); Dex discovery from pods may fail unless external DNS resolves the ingress host.');
  }

  const existingClientSecret = await readK8sSecretKey({
    namespace,
    secretName: 'vigil-dex-client',
    key: 'clientSecret',
    clusterName,
    provider
  });
  const clientSecret = existingClientSecret || generateSecretToken(24);

  const dexManifests = buildDexManifests({
    namespace,
    ingressHost,
    tlsSecretName,
    ldapCfg,
    podLdapTarget,
    clientSecret,
    ldapEgressCidrs,
    allowWideLdapEgress: wideEgressOptIn
  });
  await safeKubectlApply(dexManifests, { clusterName, provider, requireContext: true });

  const tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vigil-ldap-helm-'));
  const helmValuesFile = path.join(tempDir, 'ldap-values.yaml');
  await fs.writeFile(
    helmValuesFile,
    yamlDump(buildVigilLdapHelmValuesOverride({ ingressHost })),
    { mode: 0o600 }
  );

  // B2-16/V32: do not hand the caller the client secret or bind
  // password. finalize re-resolves LDAP config itself when needed.
  const { bindPassword: _redactedBindPassword, ...safeLdapCfg } = ldapCfg;
  return {
    enabled: true,
    namespace,
    releaseName,
    ingressHost,
    helmValuesFile,
    ldapCfg: safeLdapCfg,
    podLdapTarget,
    ingressDns,
    cleanup: async () => {
      try {
        await fs.rm(tempDir, { recursive: true, force: true });
      } catch {
        // ignore temp cleanup failure
      }
    }
  };
}

/**
 * Post-Helm LDAP integration finalization: configure Vigil SSO + SCIM, deploy CronJob,
 * and perform initial SCIM sync of OpenLDAP `vigil` group members.
 */
export async function finalizeVigilSocLdapPostHelm({
  namespace = 'vigil-soc',
  releaseName = 'vigil',
  ingressHost,
  domain = null,
  clusterName = 'vigilante-dev',
  provider = null,
  ldapCfg,
  podLdapTarget,
  onLog = null,
  allowWideLdapEgress = false
}) {
  // prepare no longer returns secrets; re-resolve full LDAP config
  // (incl. bind password) here when the passed config lacks it.
  const resolvedLdapCfg = resolveVigilanteLdapConfig();
  const effectiveLdapCfg = ldapCfg?.bindPassword
    ? ldapCfg
    : { ...resolvedLdapCfg, ...(ldapCfg || {}), bindPassword: resolvedLdapCfg.bindPassword };
  const effectivePodTarget = podLdapTarget || resolvePodReachableLdapTarget(effectiveLdapCfg, provider);
  // AB-18 fail-fast: same egress-narrowing refusal as prepare, before
  // any SSO/SCIM writes. (In the normal install flow prepare already
  // refused; standalone finalize callers get the same guarantee.)
  const ldapEgressCidrs = await resolveLdapEgressCidrs(effectivePodTarget);
  const wideEgressOptIn = ldapWideEgressOptedIn(allowWideLdapEgress);
  if (!ldapEgressCidrs && !wideEgressOptIn) {
    throw wideLdapEgressError(effectivePodTarget.host);
  }
  if (!ldapEgressCidrs && onLog) {
    onLog('[vigil-sync] WARNING: LDAP target host could not be resolved to an IP; sync NetworkPolicy egress stays 0.0.0.0/0 on the LDAP port (explicit wide-egress opt-in). Set a podUri with an IP to narrow it.');
  }
  const bootstrapRes = await bootstrapVigilSsoAndScim({
    namespace,
    releaseName,
    ingressHost,
    domain,
    clusterName,
    provider,
    vigilGroup: effectiveLdapCfg?.vigilGroup || DEFAULT_VIGIL_GROUP,
    onLog
  });

  const backendServiceName = resolveVigilBackendServiceName(releaseName);
  const cronManifests = buildVigilSyncCronJobManifests({
    namespace,
    backendServiceName,
    ldapCfg: effectiveLdapCfg,
    podLdapTarget: effectivePodTarget,
    scimToken: bootstrapRes.scimToken,
    vigilGroup: effectiveLdapCfg?.vigilGroup || DEFAULT_VIGIL_GROUP,
    ldapEgressCidrs,
    allowWideLdapEgress: wideEgressOptIn
  });
  await safeKubectlApply(cronManifests, { clusterName, provider, requireContext: true });

  const syncRes = await syncLdapGroupToVigilSoc({
    namespace,
    releaseName,
    clusterName,
    provider,
    scimToken: bootstrapRes.scimToken,
    onLog
  });

  return {
    // V23: partial sync / discovery warning is not complete success.
    ok: bootstrapRes.ok !== false && !bootstrapRes.discoverWarning && syncRes.ok !== false,
    bootstrap: {
      issuer: bootstrapRes.issuer,
      version: bootstrapRes.version,
      syncEnabled: bootstrapRes.syncEnabled,
      discoverWarning: bootstrapRes.discoverWarning || null
    },
    sync: syncRes
  };
}

/**
 * Remove Dex, CronJob, and CA bundle resources created for Vigil <-> OpenLDAP integration.
 */
export async function cleanupVigilSocLdapIntegration({
  namespace = 'vigil-soc',
  clusterName = 'vigilante-dev',
  provider = null,
  ingressHost = null,
  onLog = null
}) {
  const kubeEnv = getKubeExecutionEnv();
  // V28: context is resolved (and throws on no-match) before any
  // delete, so cleanup cannot run against the ambient cluster.
  const ctxArgs = await getClusterContextArgs(clusterName, provider);
  const failures = [];
  const removed = [];
  const warnings = [];

  const targets = [
    ['ingress', 'vigil-dex'],
    ['service', 'vigil-dex'],
    ['deployment', 'vigil-dex'],
    ['configmap', 'vigil-dex-config'],
    ['secret', 'vigil-dex-client'],
    ['networkpolicy', 'vigil-dex'],
    ['cronjob', 'vigil-ldap-sync'],
    ['configmap', 'vigil-ldap-sync-script'],
    ['secret', 'vigil-ldap-sync-auth'],
    ['networkpolicy', 'vigil-ldap-sync'],
    ['secret', 'vigil-breakglass-admin'],
    ['configmap', 'vigil-ca-bundle']
  ];

  for (const [kind, name] of targets) {
    const res = await execa(
      'kubectl',
      [...ctxArgs, 'delete', kind, name, '-n', namespace, '--ignore-not-found=true'],
      { env: kubeEnv, reject: false }
    );
    if (res.exitCode !== 0) {
      failures.push(`delete ${kind}/${name}: ${(res.stderr || res.stdout || '').trim()}`);
    } else {
      removed.push(`${kind}/${name}`);
    }
  }

  // Remove the CoreDNS override key for this ingress host (only the
  // exact key; other tenants' keys are preserved). Without an
  // ingressHost we cannot know which key is ours, so say so.
  if (ingressHost) {
    try {
      const host = assertDnsHostname(ingressHost, 'ingressHost');
      const keyName = `vigil-${host.replace(/[^a-zA-Z0-9.-]/g, '-')}.override`;
      const cmRes = await execa(
        'kubectl',
        [...ctxArgs, 'get', 'cm', 'coredns-custom', '-n', 'kube-system', '-o', 'json'],
        { env: kubeEnv, reject: false }
      );
      if (cmRes.exitCode === 0 && cmRes.stdout.trim()) {
        const parsed = JSON.parse(cmRes.stdout);
        const data = { ...(parsed?.data || {}) };
        if (keyName in data) {
          delete data[keyName];
          await safeKubectlApply(
            yamlDump({
              apiVersion: 'v1',
              kind: 'ConfigMap',
              metadata: { name: 'coredns-custom', namespace: 'kube-system' },
              data
            }),
            { clusterName, provider, ctxArgs }
          );
          removed.push(`configmap/coredns-custom key ${keyName}`);
          const restartRes = await execa(
            'kubectl',
            [...ctxArgs, 'rollout', 'restart', 'deployment/coredns', '-n', 'kube-system'],
            { env: kubeEnv, reject: false }
          );
          if (restartRes.exitCode !== 0) {
            failures.push(`coredns rollout restart: ${(restartRes.stderr || restartRes.stdout || '').trim()}`);
          }
        }
      } else if (cmRes.exitCode !== 0 && !/notfound|not found/i.test(`${cmRes.stderr || ''} ${cmRes.stdout || ''}`)) {
        failures.push(`read coredns-custom: ${(cmRes.stderr || cmRes.stdout || '').trim()}`);
      }
    } catch (err) {
      failures.push(`coredns cleanup: ${err.message}`);
    }
  } else {
    warnings.push('CoreDNS override key not removed (no ingressHost supplied to cleanup).');
  }

  // Remove local sync state (contains the SCIM token) and strip the
  // token from the Axonwall state file. Previously cleanup only
  // flipped enabled:false and left the token in both files (V27/V28).
  try {
    await fs.rm(getLocalSyncStatePath(namespace), { force: true });
    removed.push('local sync state file');
  } catch (err) {
    failures.push(`remove local sync state: ${err.message}`);
  }
  try {
    const axonDoc = await readJsonFileSafe(DEFAULT_AXONWALL_SCIM_CONFIG_PATH);
    if (axonDoc && (!axonDoc.namespace || axonDoc.namespace === namespace)) {
      const { scimToken: _removedToken, ...rest } = axonDoc;
      await writePrivateJsonFile(DEFAULT_AXONWALL_SCIM_CONFIG_PATH, {
        ...rest,
        enabled: false,
        updatedAt: new Date().toISOString()
      });
      removed.push('axonwall sync state token');
    }
  } catch (err) {
    failures.push(`axonwall sync state cleanup: ${err.message}`);
  }

  // Honest residuals: Vigil's own DB still holds SSO settings, the
  // break-glass user, and SCIM token validity. Those live behind the
  // backend and are not revoked here; do not claim otherwise.
  warnings.push(
    'Vigil SSO settings, break-glass user, and SCIM token validity in the Vigil database were NOT revoked by cleanup; disable/revoke them in Vigil if decommissioning.'
  );

  const result = { ok: failures.length === 0, namespace, removed, failures, warnings };
  if (onLog) {
    onLog(
      failures.length === 0
        ? `[vigil-sync] Cleaned up Dex & LDAP sync resources in namespace '${namespace}'.`
        : `[vigil-sync] Cleanup in namespace '${namespace}' INCOMPLETE: ${failures.join('; ')}`
    );
    for (const w of warnings) onLog(`[vigil-sync] warning: ${w}`);
  }
  if (failures.length > 0) {
    const err = new Error(`Vigil LDAP cleanup incomplete in namespace '${namespace}': ${failures.join('; ')}`);
    err.cleanupResult = result;
    throw err;
  }
  return result;
}
