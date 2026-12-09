import crypto from 'node:crypto';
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
  parseLdapTarget,
  resolveVigilanteLdapConfig
} from './authz-ldap.js';

export const DEFAULT_DEX_CONNECTOR_ID = 'axonwall-ldap';
export const DEFAULT_DEX_CLIENT_ID = 'vigil-soc';
export const DEFAULT_DEX_IMAGE = 'ghcr.io/dexidp/dex:v2.41.1';
export const DEFAULT_SYNC_CRON_IMAGE = 'node:22-alpine';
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

resolved_issuer = expected_issuer
last_discover_err = None
for _ in range(5):
    try:
        resolved_issuer = sso_settings.discover(discovery_url)
        last_discover_err = None
        break
    except Exception as exc:
        last_discover_err = str(exc)
        time.sleep(2)

with unit_of_work() as session:
    bg_user = session.query(User).filter(User.username == bg_username).one_or_none()
    bg_created = False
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
        bg_user.break_glass_at = utcnow()
        principals.add_for_user(session, bg_user)
        session.add(bg_user)
        session.flush()
        bg_created = True
    else:
        bg_user.role_id = "role-admin"
        bg_user.is_active = True
        if bg_user.break_glass_at is None:
            bg_user.break_glass_at = utcnow()
        if not bg_user.password_hash:
            bg_user.password_hash = password_hash.hash(bg_password)
        if not bg_user.mfa_recovery_codes:
            bg_user.mfa_recovery_codes = password_hash.hash_set(bg_recovery_codes)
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
      host = pickHostBridgeIpv4() || 'host.k3d.internal';
    }
  }

  return {
    uri: `${scheme}://${host}:${parsed.port}`,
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
  includeSystemCas = true
} = {}) {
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

  for (const filePath of [certPath, ...(extraCaFiles || [])]) {
    if (filePath && fsSync.existsSync(filePath)) {
      try {
        appendPem(await fs.readFile(filePath, 'utf8'));
      } catch {
        // ignore unreadable CA file
      }
    }
  }

  return blocks.length > 0 ? `${blocks.join('\n')}\n` : '';
}

export function buildVigilCaBundleConfigMapYaml({
  namespace = 'vigil-soc',
  configMapName = 'vigil-ca-bundle',
  caBundlePem = ''
}) {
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
  dexImage = DEFAULT_DEX_IMAGE
}) {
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
                capabilities: { drop: ['ALL'] }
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
        'traefik.ingress.kubernetes.io/router.entrypoints': 'web,websecure'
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

  return [secretDoc, configMapDoc, deploymentDoc, serviceDoc, ingressDoc].map(d => yamlDump(d)).join('\n---\n');
}

function buildInClusterSyncScriptSource() {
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
    const onErr = (e) => reject(e);
    if (isTls) {
      const opts = { host, port, rejectUnauthorized: REJECT_UNAUTH };
      if (CA_FILE && fs.existsSync(CA_FILE)) opts.ca = [fs.readFileSync(CA_FILE)];
      s = tls.connect(opts, () => resolve(s));
    } else {
      s = net.connect({ host, port }, () => resolve(s));
    }
    s.on('error', onErr);
  });

  let buf = Buffer.alloc(0);
  let msgId = 1;
  let pending = null;
  sock.on('data', (chunk) => {
    buf = Buffer.concat([buf, chunk]);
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

  const bind = () => new Promise((resolve) => {
    const id = msgId++;
    pending = { type: 'bind', resolve };
    const req = berEl(0x60, Buffer.concat([berInt(3), berOct(BIND_DN), berEl(0x80, Buffer.from(BIND_PW, 'utf8'))]));
    sock.write(berSeq([berInt(id), req]));
  });
  const search = (base, filter, attributes) => new Promise((resolve) => {
    const id = msgId++;
    pending = { type: 'search', entries: [], resolve };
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
    const uRes = await search(USER_BASE, '(uid=*)', ['uid', 'cn', 'displayName', 'mail', 'memberOf', 'pwdAccountLockedTime']);
    if (gRes.resultCode !== 0 || uRes.resultCode !== 0) {
      throw new Error('LDAP search failed (' + gRes.resultCode + '/' + uRes.resultCode + ')');
    }
    return { groups: gRes.entries, users: uRes.entries };
  } finally {
    sock.destroy();
  }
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
  const res = await fetch(SCIM_BASE + rel, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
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
    if (!res.length || items.length >= (data?.totalResults || 0) || res.length < 200) break;
    startIndex += res.length;
  }
  return items;
}

const { groups, users } = await ldapQueryAll();
const groupMap = new Map();
for (const ge of groups) {
  const cn = ge.attrs.cn?.[0]?.trim();
  if (!cn) continue;
  if (!groupMap.has(cn)) groupMap.set(cn, new Set());
  for (const m of ge.attrs.memberuid || []) if (m.trim()) groupMap.get(cn).add(m.trim());
  for (const d of [...(ge.attrs.member || []), ...(ge.attrs.uniquemember || [])]) {
    const m = /^(?:uid|cn)=([^,]+)/i.exec(d.trim());
    if (m) groupMap.get(cn).add(m[1].trim());
  }
}

const domain = deriveDomain(BASE_DN);
const desired = new Map();
const desiredByUid = new Map();
for (const ue of users) {
  const uid = ue.attrs.uid?.[0]?.trim();
  if (!uid || (ue.attrs.pwdaccountlockedtime || []).length > 0) continue;
  const userGroups = new Set();
  for (const mo of ue.attrs.memberof || []) {
    const m = /^cn=([^,]+)/i.exec(mo.trim());
    const cn = m ? m[1].trim() : mo.trim();
    if (cn) userGroups.add(cn);
  }
  for (const [cn, set] of groupMap.entries()) if (set.has(uid)) userGroups.add(cn);
  if (!userGroups.has(VIGIL_GROUP)) continue;
  const extId = dexSub(uid);
  const rawMail = ue.attrs.mail?.[0]?.trim() || '';
  const email = rawMail.includes('@') ? rawMail : uid + '@' + domain;
  const display = (ue.attrs.displayname?.[0] || ue.attrs.cn?.[0] || uid).trim();
  const du = { uid, extId, email, display };
  desired.set(extId, du);
  desiredByUid.set(uid, du);
}

const existingUsers = await listAll('/Users');
const existingByExt = new Map(existingUsers.filter(u => u.externalId).map(u => [u.externalId, u]));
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
    if (res.data?.id) activeScimIds.set(du.uid, res.data.id);
    continue;
  }
  activeScimIds.set(du.uid, ex.id);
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
    if (e.status === 409) console.warn('[vigil-ldap-sync] skipped deactivation of', ex.userName, '(409 last_manager)');
    else throw e;
  }
}

const existingGroups = await listAll('/Groups');
const groupByExt = new Map(existingGroups.filter(g => g.externalId).map(g => [g.externalId, g]));
const tracked = Array.from(new Set([...ROLE_GROUPS, VIGIL_GROUP]));
for (const gCn of tracked) {
  const members = [];
  for (const uid of [...(groupMap.get(gCn) || [])].sort()) {
    const id = activeScimIds.get(uid);
    if (id) members.push({ value: id, display: desiredByUid.get(uid)?.display || uid });
  }
  const cur = groupByExt.get(gCn);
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

console.log(JSON.stringify({ ok: true, desired: desired.size, created, updated, deactivated, groupsSynced }));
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
  image = DEFAULT_SYNC_CRON_IMAGE
}) {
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
      successfulJobsHistoryLimit: 2,
      failedJobsHistoryLimit: 3,
      jobTemplate: {
        spec: {
          template: {
            metadata: {
              labels: { app: 'vigil-ldap-sync' }
            },
            spec: {
              restartPolicy: 'OnFailure',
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
                    capabilities: { drop: ['ALL'] }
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

  return [secretDoc, scriptConfigMapDoc, cronJobDoc].map(d => yamlDump(d)).join('\n---\n');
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

  let existingData = {};
  const existingCmRes = await execa(
    'kubectl',
    [...ctxArgs, 'get', 'cm', 'coredns-custom', '-n', 'kube-system', '-o', 'json'],
    { env: kubeEnv, reject: false }
  );
  if (existingCmRes.exitCode === 0 && existingCmRes.stdout.trim()) {
    try {
      const parsed = JSON.parse(existingCmRes.stdout);
      if (parsed?.data && typeof parsed.data === 'object') {
        existingData = { ...parsed.data };
      }
    } catch {
      // ignore malformed JSON
    }
  }

  const keyName = `vigil-${ingressHost.replace(/[^a-zA-Z0-9.-]/g, '-')}.override`;
  const desiredBlock = `hosts {\n  ${traefikIp} ${ingressHost}\n  fallthrough\n}\n`;
  if (existingData[keyName] === desiredBlock) {
    return { updated: false, traefikIp, keyName };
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

  await safeKubectlApply(cmYaml, { clusterName, provider });
  await execa(
    'kubectl',
    [...ctxArgs, 'rollout', 'restart', 'deployment/coredns', '-n', 'kube-system'],
    { env: kubeEnv, reject: false }
  );
  await execa(
    'kubectl',
    [...ctxArgs, 'rollout', 'status', 'deployment/coredns', '-n', 'kube-system', '--timeout=30s'],
    { env: kubeEnv, reject: false }
  );
  return { updated: true, traefikIp, keyName };
}

function getLocalSyncStatePath(namespace = 'vigil-soc') {
  const safeNs = String(namespace || 'vigil-soc').replace(/[^a-zA-Z0-9._-]/g, '-');
  return path.join(getVigilanteConfigDir(), 'vigil-sync', `${safeNs}.json`);
}

async function readJsonFileSafe(filePath) {
  try {
    if (!fsSync.existsSync(filePath)) return null;
    const raw = await fs.readFile(filePath, 'utf8');
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

async function writePrivateJsonFile(filePath, obj) {
  const dir = path.dirname(filePath);
  await fs.mkdir(dir, { recursive: true, mode: 0o700 });
  await fs.writeFile(filePath, JSON.stringify(obj, null, 2) + '\n', { mode: 0o600 });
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
  const url = `${baseUrl.replace(/\/+$/, '')}${relPath}`;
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
    body: body !== undefined ? JSON.stringify(body) : undefined
  });

  const text = await res.text();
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
    if (page.length === 0 || resources.length >= total || page.length < count) {
      break;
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
  fetchImpl = globalThis.fetch
}) {
  if (!scimBaseUrl) throw new Error('scimBaseUrl is required');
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
    const email = deriveUserEmail(username, user.email, baseDN);
    const displayName = String(user.displayName || '').trim() || username;
    const entry = { username, externalId, email, displayName, groups };
    desiredByExternal.set(externalId, entry);
    desiredByUsername.set(username, entry);
  }

  const summary = {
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
      existingByExternal.set(eu.externalId, eu);
    }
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
        activeUserIdByUsername.set(du.username, `dry-${du.username}`);
        continue;
      }
      try {
        const res = await scimRequest(fetchImpl, scimBaseUrl, scimToken, 'POST', '/Users', payload);
        if (res.statusCode === 201) summary.created++;
        else summary.reactivated++;
        if (res.data?.id) {
          activeUserIdByUsername.set(du.username, res.data.id);
        }
      } catch (err) {
        summary.skipped++;
        summary.warnings.push(`user ${du.username} create failed: ${err.message}`);
      }
      continue;
    }

    activeUserIdByUsername.set(du.username, existing.id);

    const ops = [];
    if (!existing.active) {
      ops.push({ op: 'replace', path: 'active', value: true });
    }
    if (normalizeScimUsernameLocalPart(existing.userName) !== du.username) {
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
      summary.warnings.push(`deactivate user ${eu.userName || eu.id}: ${err.message}`);
    }
  }

  let existingGroups = [];
  try {
    existingGroups = await listAllScimResources(fetchImpl, scimBaseUrl, scimToken, '/Groups');
  } catch (err) {
    summary.warnings.push(`failed to list SCIM groups: ${err.message}`);
    return summary;
  }

  const scimGroupByExternal = new Map();
  for (const sg of existingGroups) {
    if (sg?.externalId) scimGroupByExternal.set(sg.externalId, sg);
  }

  const trackedGroups = Array.from(
    new Set([...DEFAULT_VIGIL_GROUP_ROLES.map(r => r.group), vigilGroup].filter(Boolean))
  );

  for (const groupCn of trackedGroups) {
    const rawMembers = Array.isArray(ldapGroups?.[groupCn]) ? ldapGroups[groupCn] : [];
    const seenIds = new Set();
    const desiredIds = [];
    const membersPayload = [];

    for (const uname of rawMembers) {
      const scimId = activeUserIdByUsername.get(uname);
      if (scimId && !seenIds.has(scimId)) {
        seenIds.add(scimId);
        desiredIds.push(scimId);
        membersPayload.push({
          value: scimId,
          display: desiredByUsername.get(uname)?.displayName || uname
        });
      }
    }
    membersPayload.sort((a, b) => a.value.localeCompare(b.value));

    const existingGrp = scimGroupByExternal.get(groupCn);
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
      summary.warnings.push(`group ${groupCn} update failed: ${err.message}`);
    }
  }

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

  const stateDoc = {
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
    ...(lastSummary ? { lastSyncAt: now, lastSummary } : {})
  };

  await writePrivateJsonFile(localPath, stateDoc);

  // Also mirror into Axonwall daemon state path if directory exists or parent is writable
  try {
    const axonDir = path.dirname(DEFAULT_AXONWALL_SCIM_CONFIG_PATH);
    if (fsSync.existsSync(axonDir) || fsSync.existsSync('/var/lib/axonwall')) {
      const axonDoc = {
        enabled: true,
        scimBaseUrl: ingressScimUrl || 'https://127.0.0.1/scim/v2',
        fallbackUrl: ingressHost ? `http://127.0.0.1/scim/v2` : clusterScimUrl,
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

  const kubeEnv = getKubeExecutionEnv();
  const ctxArgs = await getClusterContextArgs(clusterName, provider);
  const backendDeploy = resolveVigilBackendServiceName(releaseName);
  const ldapCfg = resolveVigilanteLdapConfig();

  if (onLog) onLog(`[vigil-sync] Waiting for Dex and Vigil backend (${backendDeploy}) readiness...`);
  await execa(
    'kubectl',
    [...ctxArgs, 'rollout', 'status', 'deployment/vigil-dex', '-n', namespace, '--timeout=120s'],
    { env: kubeEnv, reject: false }
  );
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
  const scimToken = parsed.scimToken || existingScimToken;
  if (!scimToken) {
    throw new Error('Vigil SSO/SCIM bootstrap completed without returning or preserving a SCIM token');
  }

  if (parsed.breakGlassCreated || !existingBgPass) {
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
    await safeKubectlApply(bgSecretYaml, { clusterName, provider });
  }

  await persistSyncConfigs({
    namespace,
    releaseName,
    domain,
    ingressHost,
    scimToken,
    ldapCfg
  });

  if (onLog) {
    onLog(`[vigil-sync] Configured Vigil SSO issuer ${parsed.issuer} and SCIM directory sync.`);
  }

  return {
    ...parsed,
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
  onLog = null,
  fetchImpl = globalThis.fetch
} = {}) {
  const ldapRes = await listLdapUsersForVigilSync(ldapOverrides);
  if (!ldapRes.ok) {
    throw new Error(ldapRes.error || `OpenLDAP query failed (${ldapRes.code})`);
  }

  const savedLocal = await readJsonFileSafe(getLocalSyncStatePath(namespace));
  const savedAxon = await readJsonFileSafe(DEFAULT_AXONWALL_SCIM_CONFIG_PATH);

  const token =
    scimToken ||
    (await readK8sSecretKey({
      namespace,
      secretName: 'vigil-ldap-sync-auth',
      key: 'SCIM_TOKEN',
      clusterName,
      provider
    })) ||
    savedLocal?.scimToken ||
    savedAxon?.scimToken;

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

    const summary = await reconcileLdapUsersToVigilScim({
      scimBaseUrl: effectiveBaseUrl,
      scimToken: token,
      baseDN: ldapRes.baseDN,
      ldapUsers: ldapRes.users,
      ldapGroups: ldapRes.groups,
      vigilGroup: ldapRes.vigilGroup,
      connectorId: DEFAULT_DEX_CONNECTOR_ID,
      dryRun,
      fetchImpl
    });

    if (!dryRun && savedLocal) {
      await writePrivateJsonFile(getLocalSyncStatePath(namespace), {
        ...savedLocal,
        lastSyncAt: new Date().toISOString(),
        lastSummary: summary
      });
    }

    if (onLog) {
      onLog(
        `[vigil-sync] ${dryRun ? '[dry-run] ' : ''}desired=${summary.desiredUsers} created=${summary.created} reactivated=${summary.reactivated} updated=${summary.updated} deactivated=${summary.deactivated} groupsSynced=${summary.groupsSynced}`
      );
    }

    return {
      ok: true,
      namespace,
      releaseName,
      vigilGroup: ldapRes.vigilGroup,
      ...summary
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
  const localState = await readJsonFileSafe(getLocalSyncStatePath(namespace));
  const axonState = await readJsonFileSafe(DEFAULT_AXONWALL_SCIM_CONFIG_PATH);

  let ldapUsers = null;
  if (ldapCfg.enabled) {
    try {
      ldapUsers = await listLdapUsersForVigilSync(ldapOverrides);
    } catch {
      ldapUsers = null;
    }
  }

  let dexReady = false;
  let cronJobPresent = false;
  let secretConfigured = false;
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
    dexReady = Number(dexRes.stdout.trim() || 0) >= 1;
    cronJobPresent = cronRes.exitCode === 0;
    secretConfigured = secRes.exitCode === 0;
  } catch {
    // Cluster may not be running yet
  }

  return {
    ldapEnabled: ldapCfg.enabled,
    vigilGroup: ldapCfg.vigilGroup,
    namespace,
    releaseName,
    configured: Boolean(secretConfigured || localState?.scimToken || axonState?.scimToken),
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
  ldapOverrides = {}
}) {
  const ldapCfg = resolveVigilanteLdapConfig(ldapOverrides);
  if (!ldapCfg.enabled) {
    return { enabled: false, helmValuesFile: null, cleanup: async () => {} };
  }

  if (onLog) onLog(`[vigil-sync] OpenLDAP enabled (${ldapCfg.uri}); preparing Dex OIDC + CA bundle for '${ingressHost}'...`);
  await ensureNamespace(namespace, { clusterName, provider });

  const caBundlePem = await buildCombinedCaBundlePem({
    certPath,
    extraCaFiles: ldapCfg.tlsCaFile ? [ldapCfg.tlsCaFile] : []
  });
  await safeKubectlApply(
    buildVigilCaBundleConfigMapYaml({ namespace, caBundlePem }),
    { clusterName, provider }
  );

  await ensureInClusterIngressDns({ ingressHost, clusterName, provider, onLog });

  const podLdapTarget = resolvePodReachableLdapTarget(ldapCfg, provider);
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
    clientSecret
  });
  await safeKubectlApply(dexManifests, { clusterName, provider });

  const tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vigil-ldap-helm-'));
  const helmValuesFile = path.join(tempDir, 'ldap-values.yaml');
  await fs.writeFile(
    helmValuesFile,
    yamlDump(buildVigilLdapHelmValuesOverride({ ingressHost })),
    { mode: 0o600 }
  );

  return {
    enabled: true,
    namespace,
    releaseName,
    ingressHost,
    helmValuesFile,
    ldapCfg,
    podLdapTarget,
    clientSecret,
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
  onLog = null
}) {
  const bootstrapRes = await bootstrapVigilSsoAndScim({
    namespace,
    releaseName,
    ingressHost,
    domain,
    clusterName,
    provider,
    vigilGroup: ldapCfg?.vigilGroup || DEFAULT_VIGIL_GROUP,
    onLog
  });

  const backendServiceName = resolveVigilBackendServiceName(releaseName);
  const cronManifests = buildVigilSyncCronJobManifests({
    namespace,
    backendServiceName,
    ldapCfg,
    podLdapTarget,
    scimToken: bootstrapRes.scimToken,
    vigilGroup: ldapCfg?.vigilGroup || DEFAULT_VIGIL_GROUP
  });
  await safeKubectlApply(cronManifests, { clusterName, provider });

  const syncRes = await syncLdapGroupToVigilSoc({
    namespace,
    releaseName,
    clusterName,
    provider,
    scimToken: bootstrapRes.scimToken,
    onLog
  });

  return {
    bootstrap: {
      issuer: bootstrapRes.issuer,
      version: bootstrapRes.version,
      syncEnabled: bootstrapRes.syncEnabled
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
  onLog = null
}) {
  const kubeEnv = getKubeExecutionEnv();
  const ctxArgs = await getClusterContextArgs(clusterName, provider);

  const targets = [
    ['ingress', 'vigil-dex'],
    ['service', 'vigil-dex'],
    ['deployment', 'vigil-dex'],
    ['configmap', 'vigil-dex-config'],
    ['secret', 'vigil-dex-client'],
    ['cronjob', 'vigil-ldap-sync'],
    ['configmap', 'vigil-ldap-sync-script'],
    ['secret', 'vigil-ldap-sync-auth'],
    ['secret', 'vigil-breakglass-admin'],
    ['configmap', 'vigil-ca-bundle']
  ];

  for (const [kind, name] of targets) {
    await execa(
      'kubectl',
      [...ctxArgs, 'delete', kind, name, '-n', namespace, '--ignore-not-found=true'],
      { env: kubeEnv, reject: false }
    );
  }

  try {
    const axonDoc = await readJsonFileSafe(DEFAULT_AXONWALL_SCIM_CONFIG_PATH);
    if (axonDoc && (!axonDoc.namespace || axonDoc.namespace === namespace)) {
      await writePrivateJsonFile(DEFAULT_AXONWALL_SCIM_CONFIG_PATH, {
        ...axonDoc,
        enabled: false,
        updatedAt: new Date().toISOString()
      });
    }
  } catch {
    // ignore cleanup failure on host state file
  }

  if (onLog) onLog(`[vigil-sync] Cleaned up Dex & LDAP sync resources in namespace '${namespace}'.`);
}
