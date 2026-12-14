import fsSync from 'node:fs';
import net from 'node:net';
import tls from 'node:tls';
import { load as yamlLoad } from 'js-yaml';
import { getVigilanteAuthzFile, getVigilanteConfigFile } from './config.js';

export const DEFAULT_AXONWALL_PLUGIN_PATHS = [
  '/etc/axonwall/ldap-plugins/vigilante.json',
  '/etc/axonwall/ldap-plugins/core-vigilante.json',
  '/etc/axonwall/vigilante/ldap.json',
  '/var/lib/axonwall/vigilante/ldap.json'
];

export const DEFAULT_ROLE_MAPPING = {
  ownerGroups: ['axonwall-admin'],
  adminGroups: ['vigilante-admin'],
  operatorGroups: ['axonwall-operator', 'vigilante-operator'],
  viewerGroups: ['axonwall-readonly', 'vigilante-readonly']
};

export const DEFAULT_VIGIL_GROUP = 'vigil';

/**
 * RFC 4515 Section 3: Escape special characters in LDAP search filter assertion values.
 * @param {string} value
 * @returns {string}
 */
export function escapeLdapFilter(value) {
  return String(value ?? '').replace(/[\0*()\\]/g, ch => {
    const hex = ch.charCodeAt(0).toString(16).padStart(2, '0');
    return `\\${hex}`;
  });
}

/**
 * RFC 4514: Escape special characters in LDAP Relative Distinguished Name (RDN) values.
 * @param {string} value
 * @returns {string}
 */
export function escapeLdapDnValue(value) {
  const s = String(value ?? '');
  if (!s) return '';
  let out = '';
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    const code = ch.charCodeAt(0);
    if (code === 0) {
      out += '\\00';
    } else if (i === 0 && (ch === ' ' || ch === '#')) {
      out += `\\${ch}`;
    } else if (i === s.length - 1 && ch === ' ') {
      out += '\\ ';
    } else if (['"', '+', ',', ';', '<', '>', '\\'].includes(ch)) {
      out += `\\${ch}`;
    } else {
      out += ch;
    }
  }
  return out;
}

/**
 * Parse the first RDN of a DN (RFC 4514): handles escaped commas and
 * other escaped chars, \XX hex escapes, and multi-valued RDNs (a+b).
 * The old /^cn=([^,]+)/ regex truncated values at escaped commas, so
 * 'cn=ops\,eu,ou=groups' mapped to group 'ops\' (V31).
 * @returns {{attr: string, value: string} | null}
 */
export function parseLdapDnFirstRdn(dn) {
  const s = String(dn || '').trim();
  if (!s) return null;
  // First unescaped '=' separates attr from value.
  let eq = -1;
  for (let i = 0; i < s.length; i++) {
    if (s[i] === '\\') { i++; continue; }
    if (s[i] === '=') { eq = i; break; }
    if (s[i] === ',' || s[i] === '+') break;
  }
  if (eq === -1) return null;
  const attr = s.slice(0, eq).trim().toLowerCase();
  if (!attr) return null;
  const bytes = [];
  for (let i = eq + 1; i < s.length; i++) {
    const ch = s[i];
    if (ch === '\\') {
      const hex = s.slice(i + 1, i + 3);
      if (/^[0-9a-fA-F]{2}$/.test(hex)) {
        bytes.push(parseInt(hex, 16));
        i += 2;
      } else if (i + 1 < s.length) {
        for (const b of Buffer.from(s[i + 1], 'utf8')) bytes.push(b);
        i += 1;
      }
      continue;
    }
    if (ch === ',' || ch === '+') break;
    for (const b of Buffer.from(ch, 'utf8')) bytes.push(b);
  }
  return { attr, value: Buffer.from(bytes).toString('utf8').trim() };
}

function splitCsv(val) {
  if (!val) return [];
  if (Array.isArray(val)) return val.map(x => String(x).trim()).filter(Boolean);
  return String(val)
    .split(',')
    .map(s => s.trim())
    .filter(Boolean);
}

/**
 * Resolve Vigilante LDAP configuration from:
 * 1. Explicit overrides
 * 2. Axonwall plugin binding JSON (/etc/axonwall/ldap-plugins/vigilante.json, /etc/axonwall/vigilante/ldap.json, etc.)
 * 3. Vigilante config.yaml / authz.yaml (ldap section)
 * 4. VIGILANTE_LDAP_* environment variables
 *
 * @param {Object} [overrides]
 */
export function resolveVigilanteLdapConfig(overrides = {}) {
  let fileBinding = null;
  let discoveredPath = null;

  const candidatePaths = [
    overrides.pluginConfigPath,
    process.env.VIGILANTE_LDAP_CONFIG_PATH,
    process.env.VIGILANTE_LDAP_PLUGIN_CONFIG_PATH,
    ...DEFAULT_AXONWALL_PLUGIN_PATHS
  ].filter(Boolean);

  for (const p of candidatePaths) {
    try {
      if (fsSync.existsSync(p)) {
        const raw = fsSync.readFileSync(p, 'utf8');
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === 'object') {
          fileBinding = parsed;
          discoveredPath = p;
          break;
        }
      }
    } catch {
      // Ignore unreadable or malformed file and try next candidate
    }
  }

  let yamlLdap = null;
  const yamlCandidates = [
    overrides.configFilePath || getVigilanteConfigFile(),
    overrides.authzFilePath || getVigilanteAuthzFile()
  ].filter(Boolean);

  for (const yp of yamlCandidates) {
    try {
      if (fsSync.existsSync(yp)) {
        const raw = fsSync.readFileSync(yp, 'utf8');
        const parsed = yamlLoad(raw);
        if (parsed && typeof parsed === 'object' && parsed.ldap && typeof parsed.ldap === 'object') {
          yamlLdap = { ...(yamlLdap || {}), ...parsed.ldap };
          if (!discoveredPath) discoveredPath = yp;
        }
      }
    } catch {
      // Ignore unreadable YAML
    }
  }

  const envEnabled = process.env.VIGILANTE_LDAP_ENABLED;
  const envUri = process.env.VIGILANTE_LDAP_URI || process.env.VIGILANTE_LDAP_URL;
  const envBaseDN = process.env.VIGILANTE_LDAP_BASE_DN;
  const envBindDN = process.env.VIGILANTE_LDAP_BIND_DN;
  const envBindPassword = process.env.VIGILANTE_LDAP_BIND_PASSWORD;

  const baseDN =
    overrides.baseDN ||
    envBaseDN ||
    fileBinding?.baseDn ||
    fileBinding?.baseDN ||
    yamlLdap?.baseDN ||
    yamlLdap?.baseDn ||
    'dc=axonwall,dc=local';

  const uri =
    overrides.uri ||
    envUri ||
    fileBinding?.url ||
    fileBinding?.uri ||
    yamlLdap?.uri ||
    yamlLdap?.url ||
    'ldap://127.0.0.1:389';

  const enabled =
    overrides.enabled !== undefined
      ? Boolean(overrides.enabled)
      : envEnabled !== undefined
      ? envEnabled === 'true' || envEnabled === '1'
      : yamlLdap?.enabled !== undefined
      ? Boolean(yamlLdap.enabled)
      : fileBinding?.enabled !== undefined
      ? Boolean(fileBinding.enabled)
      : Boolean(fileBinding || envUri || envBaseDN);

  const bindDN =
    overrides.bindDN !== undefined
      ? overrides.bindDN
      : envBindDN ||
        fileBinding?.bindDn ||
        fileBinding?.bindDN ||
        yamlLdap?.bindDN ||
        yamlLdap?.bindDn ||
        '';

  // V29: an overridden URI must not inherit the stored bind password.
  // Mixing sources let a caller point `uri` at an attacker server and
  // exfiltrate the configured bind password on bind. If the caller
  // overrides the target, they must also supply the password for it;
  // otherwise the password is dropped (bind then fails closed as
  // half-configured rather than leaking).
  const bindPassword =
    overrides.bindPassword !== undefined
      ? overrides.bindPassword
      : overrides.uri
      ? ''
      : envBindPassword ||
        fileBinding?.bindPassword ||
        yamlLdap?.bindPassword ||
        '';

  const userSearchBase =
    overrides.userSearchBase ||
    process.env.VIGILANTE_LDAP_USER_SEARCH_BASE ||
    fileBinding?.userSearchBase ||
    yamlLdap?.userSearchBase ||
    `ou=users,${baseDN}`;

  const userSearchFilter =
    overrides.userSearchFilter ||
    process.env.VIGILANTE_LDAP_USER_SEARCH_FILTER ||
    fileBinding?.userSearchFilter ||
    yamlLdap?.userSearchFilter ||
    '(uid={username})';

  const groupSearchBase =
    overrides.groupSearchBase ||
    process.env.VIGILANTE_LDAP_GROUP_SEARCH_BASE ||
    fileBinding?.groupSearchBase ||
    yamlLdap?.groupSearchBase ||
    `ou=groups,${baseDN}`;

  const groupSearchFilter =
    overrides.groupSearchFilter ||
    process.env.VIGILANTE_LDAP_GROUP_SEARCH_FILTER ||
    fileBinding?.groupSearchFilter ||
    yamlLdap?.groupSearchFilter ||
    '(|(memberUid={username})(member={userDn}))';

  const bindingRoleGroups = fileBinding?.roleGroups || {};
  const yamlRoleMapping = yamlLdap?.roleMapping || {};
  const overrideMapping = overrides.roleMapping || {};

  const ownerGroups = Array.from(
    new Set([
      ...DEFAULT_ROLE_MAPPING.ownerGroups,
      ...splitCsv(process.env.VIGILANTE_LDAP_OWNER_GROUPS),
      ...splitCsv(yamlRoleMapping.ownerGroups),
      ...splitCsv(overrideMapping.ownerGroups)
    ])
  );

  const adminGroups = Array.from(
    new Set([
      ...DEFAULT_ROLE_MAPPING.adminGroups,
      ...splitCsv(bindingRoleGroups.admin).filter(g => !ownerGroups.includes(g)),
      ...splitCsv(process.env.VIGILANTE_LDAP_ADMIN_GROUPS),
      ...splitCsv(yamlRoleMapping.adminGroups),
      ...splitCsv(overrideMapping.adminGroups)
    ])
  );

  const operatorGroups = Array.from(
    new Set([
      ...DEFAULT_ROLE_MAPPING.operatorGroups,
      ...splitCsv(bindingRoleGroups.operator),
      ...splitCsv(process.env.VIGILANTE_LDAP_OPERATOR_GROUPS),
      ...splitCsv(yamlRoleMapping.operatorGroups),
      ...splitCsv(overrideMapping.operatorGroups)
    ])
  );

  const viewerGroups = Array.from(
    new Set([
      ...DEFAULT_ROLE_MAPPING.viewerGroups,
      ...splitCsv(bindingRoleGroups.readonly),
      ...splitCsv(process.env.VIGILANTE_LDAP_VIEWER_GROUPS || process.env.VIGILANTE_LDAP_READONLY_GROUPS),
      ...splitCsv(yamlRoleMapping.viewerGroups),
      ...splitCsv(overrideMapping.viewerGroups)
    ])
  );

  const autoProvisionPrincipals =
    overrides.autoProvisionPrincipals !== undefined
      ? Boolean(overrides.autoProvisionPrincipals)
      : process.env.VIGILANTE_LDAP_AUTO_PROVISION !== undefined
      ? process.env.VIGILANTE_LDAP_AUTO_PROVISION !== 'false' && process.env.VIGILANTE_LDAP_AUTO_PROVISION !== '0'
      : yamlLdap?.autoProvisionPrincipals !== undefined
      ? Boolean(yamlLdap.autoProvisionPrincipals)
      : true;

  const allowLocalBreakGlass =
    overrides.allowLocalBreakGlass !== undefined
      ? Boolean(overrides.allowLocalBreakGlass)
      : process.env.VIGILANTE_LDAP_ALLOW_BREAK_GLASS !== undefined
      ? process.env.VIGILANTE_LDAP_ALLOW_BREAK_GLASS !== 'false' && process.env.VIGILANTE_LDAP_ALLOW_BREAK_GLASS !== '0'
      : yamlLdap?.allowLocalBreakGlass !== undefined
      ? Boolean(yamlLdap.allowLocalBreakGlass)
      : true;

  // No implicit fallback role: a user whose groups map to nothing is
  // denied (NO_MAPPED_ROLE) unless an operator explicitly configures a
  // default role. The old 'viewer' default meant any valid directory
  // credential got at least viewer, even with zero mapped groups.
  const defaultRole =
    overrides.defaultRole ||
    process.env.VIGILANTE_LDAP_DEFAULT_ROLE ||
    yamlLdap?.defaultRole ||
    null;

  const timeoutMs = Number(
    overrides.timeoutMs || process.env.VIGILANTE_LDAP_TIMEOUT_MS || yamlLdap?.timeoutMs || 5000
  );

  // TLS verification for ldaps:// is ON by default. The old code passed
  // rejectUnauthorized: false unconditionally, so any certificate — a
  // self-signed cert for an unrelated CN included — was accepted, and a
  // MITM could capture the bind password and user passwords. Private-CA
  // deployments should point tlsCaFile at their CA bundle instead of
  // disabling verification; tlsRejectUnauthorized: false is an explicit,
  // insecure opt-out for lab use only.
  const tlsRejectUnauthorized =
    overrides.tlsRejectUnauthorized !== undefined
      ? Boolean(overrides.tlsRejectUnauthorized)
      : process.env.VIGILANTE_LDAP_TLS_REJECT_UNAUTHORIZED !== undefined
      ? process.env.VIGILANTE_LDAP_TLS_REJECT_UNAUTHORIZED !== 'false' &&
        process.env.VIGILANTE_LDAP_TLS_REJECT_UNAUTHORIZED !== '0'
      : fileBinding?.tlsRejectUnauthorized !== undefined
      ? Boolean(fileBinding.tlsRejectUnauthorized)
      : yamlLdap?.tlsRejectUnauthorized !== undefined
      ? Boolean(yamlLdap.tlsRejectUnauthorized)
      : true;

  const tlsCaFile =
    overrides.tlsCaFile ||
    process.env.VIGILANTE_LDAP_TLS_CA_FILE ||
    fileBinding?.tlsCaFile ||
    yamlLdap?.tlsCaFile ||
    null;

  const vigilGroup =
    overrides.vigilGroup ||
    process.env.VIGILANTE_LDAP_VIGIL_GROUP ||
    fileBinding?.roleGroups?.vigil ||
    yamlLdap?.vigilGroup ||
    DEFAULT_VIGIL_GROUP;

  const podUri =
    overrides.podUri ||
    process.env.VIGILANTE_LDAP_POD_URI ||
    fileBinding?.podUri ||
    yamlLdap?.podUri ||
    null;

  const source = overrides.uri
    ? 'override'
    : envUri || envBaseDN || envEnabled !== undefined
    ? 'env'
    : fileBinding
    ? 'axonwall-plugin'
    : yamlLdap
    ? 'config-yaml'
    : 'default';

  return {
    enabled,
    uri,
    podUri,
    baseDN,
    bindDN,
    bindPassword,
    userSearchBase,
    userSearchFilter,
    groupSearchBase,
    groupSearchFilter,
    autoProvisionPrincipals,
    allowLocalBreakGlass,
    defaultRole,
    vigilGroup,
    timeoutMs,
    tlsRejectUnauthorized,
    tlsCaFile,
    roleMapping: {
      ownerGroups,
      adminGroups,
      operatorGroups,
      viewerGroups
    },
    source,
    discoveredPath
  };
}

/**
 * Map a list of LDAP group CNs to the highest-privilege Vigilante CASL role.
 * Precedence: owner > admin > operator > viewer > defaultRole.
 * A null defaultRole means "no fallback": groups that map to nothing
 * yield null (the caller denies with NO_MAPPED_ROLE) instead of silently
 * granting a role. Pass an explicit defaultRole only when the deployment
 * deliberately wants unmapped users to have that role.
 *
 * @param {string[]} groups
 * @param {Object} [roleMapping]
 * @param {string|null} [defaultRole=null]
 * @returns {'owner' | 'admin' | 'operator' | 'viewer' | null}
 */
export function mapLdapGroupsToRole(groups = [], roleMapping = DEFAULT_ROLE_MAPPING, defaultRole = null) {
  const normalized = new Set(
    (groups || []).map(g => {
      const s = String(g).trim();
      const rdn = parseLdapDnFirstRdn(s);
      return (rdn && rdn.attr === 'cn' ? rdn.value : s).toLowerCase();
    })
  );

  const hasAny = list => (list || []).some(g => normalized.has(String(g).toLowerCase()));

  if (hasAny(roleMapping.ownerGroups)) return 'owner';
  if (hasAny(roleMapping.adminGroups)) return 'admin';
  if (hasAny(roleMapping.operatorGroups)) return 'operator';
  if (hasAny(roleMapping.viewerGroups)) return 'viewer';
  return defaultRole || null;
}

// =============================================================================
// Minimal Zero-Dependency ASN.1 BER / RFC 4511 LDAPv3 Wire Client
// =============================================================================

function berEncodeLength(len) {
  if (len < 0x80) {
    return Buffer.from([len]);
  }
  const bytes = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function berEncodeElement(tag, payload) {
  const buf = Buffer.isBuffer(payload) ? payload : Buffer.from(payload);
  return Buffer.concat([Buffer.from([tag]), berEncodeLength(buf.length), buf]);
}

function berEncodeInt(value) {
  let v = Number(value);
  if (v === 0) return berEncodeElement(0x02, Buffer.from([0]));
  const bytes = [];
  while (v > 0) {
    bytes.unshift(v & 0xff);
    v = Math.floor(v / 256);
  }
  if (bytes[0] & 0x80) bytes.unshift(0x00);
  return berEncodeElement(0x02, Buffer.from(bytes));
}

function berEncodeEnum(value) {
  return berEncodeElement(0x0a, Buffer.from([Number(value) & 0xff]));
}

function berEncodeBool(value) {
  return berEncodeElement(0x01, Buffer.from([value ? 0xff : 0x00]));
}

function berEncodeOctetString(str) {
  return berEncodeElement(0x04, Buffer.from(String(str ?? ''), 'utf8'));
}

function berEncodeSequence(items) {
  return berEncodeElement(0x30, Buffer.concat(items));
}

function berDecodeLength(buf, offset) {
  if (offset >= buf.length) return null;
  const first = buf[offset];
  if ((first & 0x80) === 0) {
    return { length: first, bytesRead: 1 };
  }
  const numBytes = first & 0x7f;
  if (numBytes === 0 || offset + 1 + numBytes > buf.length) return null;
  let length = 0;
  for (let i = 0; i < numBytes; i++) {
    length = (length << 8) | buf[offset + 1 + i];
  }
  return { length, bytesRead: 1 + numBytes };
}

function berReadElement(buf, offset = 0) {
  if (offset >= buf.length) return null;
  const tag = buf[offset];
  const lenInfo = berDecodeLength(buf, offset + 1);
  if (!lenInfo) return null;
  const valueStart = offset + 1 + lenInfo.bytesRead;
  const valueEnd = valueStart + lenInfo.length;
  if (valueEnd > buf.length) return null;
  return {
    tag,
    length: lenInfo.length,
    value: buf.subarray(valueStart, valueEnd),
    nextOffset: valueEnd
  };
}

function berReadChildren(buf) {
  const children = [];
  let offset = 0;
  while (offset < buf.length) {
    const el = berReadElement(buf, offset);
    if (!el) break;
    children.push(el);
    offset = el.nextOffset;
  }
  return children;
}

function berReadInt(el) {
  if (!el || el.value.length === 0) return 0;
  let v = 0;
  for (let i = 0; i < el.value.length; i++) {
    v = (v << 8) | el.value[i];
  }
  return v;
}

/**
 * Encode an RFC 4515 filter string into ASN.1 BER Filter bytes.
 */
function encodeLdapFilterAst(filterStr) {
  const s = String(filterStr || '').trim();
  const inner = s.startsWith('(') && s.endsWith(')') ? s.slice(1, -1).trim() : s;

  if (inner.startsWith('&') || inner.startsWith('|')) {
    const tag = inner[0] === '&' ? 0xa0 : 0xa1;
    const subFilters = splitTopLevelFilters(inner.slice(1));
    return berEncodeElement(tag, Buffer.concat(subFilters.map(encodeLdapFilterAst)));
  }

  if (inner.startsWith('!')) {
    return berEncodeElement(0xa2, encodeLdapFilterAst(inner.slice(1)));
  }

  const eqIdx = inner.indexOf('=');
  if (eqIdx === -1) {
    return berEncodeElement(0x87, Buffer.from(inner, 'utf8'));
  }

  const attr = inner.slice(0, eqIdx).trim();
  const rawVal = inner.slice(eqIdx + 1);

  if (rawVal === '*') {
    // Present filter [7] AttributeDescription
    return berEncodeElement(0x87, Buffer.from(attr, 'utf8'));
  }

  // Equality match [3] AttributeValueAssertion
  const unescapedBytes = unescapeFilterValueToBuffer(rawVal);
  return berEncodeElement(
    0xa3,
    Buffer.concat([berEncodeOctetString(attr), berEncodeElement(0x04, unescapedBytes)])
  );
}

function splitTopLevelFilters(s) {
  const parts = [];
  let depth = 0;
  let start = -1;
  for (let i = 0; i < s.length; i++) {
    if (s[i] === '(') {
      if (depth === 0) start = i;
      depth++;
    } else if (s[i] === ')') {
      depth--;
      if (depth === 0 && start !== -1) {
        parts.push(s.slice(start, i + 1));
        start = -1;
      }
    }
  }
  return parts;
}

function unescapeFilterValueToBuffer(rawVal) {
  const bytes = [];
  for (let i = 0; i < rawVal.length; i++) {
    if (rawVal[i] === '\\' && i + 2 < rawVal.length && /^[0-9a-fA-F]{2}$/.test(rawVal.slice(i + 1, i + 3))) {
      bytes.push(parseInt(rawVal.slice(i + 1, i + 3), 16));
      i += 2;
    } else {
      const charBuf = Buffer.from(rawVal[i], 'utf8');
      for (const b of charBuf) bytes.push(b);
    }
  }
  return Buffer.from(bytes);
}

function buildBindRequest(messageId, bindDN, password) {
  const bindReq = berEncodeElement(
    0x60, // [APPLICATION 0] BindRequest
    Buffer.concat([
      berEncodeInt(3), // version 3
      berEncodeOctetString(bindDN || ''),
      berEncodeElement(0x80, Buffer.from(String(password ?? ''), 'utf8')) // [0] simple auth
    ])
  );
  return berEncodeSequence([berEncodeInt(messageId), bindReq]);
}

function buildSearchRequest(messageId, baseDN, filterStr, attributes = [], options = {}) {
  const sizeLimit =
    Number.isInteger(options?.sizeLimit) && options.sizeLimit >= 0 ? options.sizeLimit : 100;
  const searchReq = berEncodeElement(
    0x63, // [APPLICATION 3] SearchRequest
    Buffer.concat([
      berEncodeOctetString(baseDN),
      berEncodeEnum(2), // wholeSubtree (2)
      berEncodeEnum(0), // neverDerefAliases (0)
      berEncodeInt(sizeLimit), // sizeLimit (0 = unlimited)
      berEncodeInt(10), // timeLimit
      berEncodeBool(false), // typesOnly
      encodeLdapFilterAst(filterStr),
      berEncodeSequence(attributes.map(a => berEncodeOctetString(a)))
    ])
  );
  return berEncodeSequence([berEncodeInt(messageId), searchReq]);
}

function buildUnbindRequest(messageId) {
  const unbindReq = berEncodeElement(0x42, Buffer.alloc(0)); // [APPLICATION 2] UnbindRequest
  return berEncodeSequence([berEncodeInt(messageId), unbindReq]);
}

export function parseLdapTarget(uri) {
  // V29: only ldap:/ldaps: are LDAP. Any other scheme used to be
  // silently treated as plain LDAP (so https://host became a cleartext
  // bind to host:389), and userinfo/path/query were silently ignored.
  const raw = String(uri || '').trim();
  if (!raw) throw new Error('LDAP URI is required.');
  const u = new URL(raw.includes('://') ? raw : `ldap://${raw}`);
  if (u.protocol !== 'ldap:' && u.protocol !== 'ldaps:') {
    throw new Error(`Unsupported LDAP URI scheme '${u.protocol}': expected ldap:// or ldaps://.`);
  }
  if (u.username || u.password) {
    throw new Error('LDAP URI must not contain userinfo credentials; configure bindDN/bindPassword separately.');
  }
  if ((u.pathname && u.pathname !== '/') || u.search || u.hash) {
    throw new Error('LDAP URI must not contain a path, query, or fragment (they would be silently ignored).');
  }
  const isTls = u.protocol === 'ldaps:';
  const host = u.hostname || '127.0.0.1';
  const port = u.port ? Number(u.port) : isTls ? 636 : 389;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid LDAP port '${u.port}'.`);
  }
  return { isTls, host, port };
}

class MinimalLdapSession {
  constructor(uri, timeoutMs = 5000, tlsOptions = {}) {
    this.uri = uri;
    this.timeoutMs = timeoutMs;
    this.tlsRejectUnauthorized = tlsOptions.rejectUnauthorized !== false;
    this.tlsCaFile = tlsOptions.caFile || null;
    this.socket = null;
    this.buffer = Buffer.alloc(0);
    this.nextMsgId = 1;
    this.pending = null;
  }

  connect() {
    const { isTls, host, port } = parseLdapTarget(this.uri);
    return new Promise((resolve, reject) => {
      let settled = false;
      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          this.close();
          reject(new Error(`LDAP connection timed out (${host}:${port})`));
        }
      }, this.timeoutMs);

      const onConnect = () => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          resolve();
        }
      };

      const onError = err => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          reject(err);
        } else if (this.pending) {
          const p = this.pending;
          this.pending = null;
          p.reject(err);
        }
      };

      if (isTls) {
        const tlsOptions = { host, port, rejectUnauthorized: this.tlsRejectUnauthorized };
        if (this.tlsCaFile) {
          try {
            tlsOptions.ca = fsSync.readFileSync(this.tlsCaFile);
          } catch (err) {
            // Fail closed: never silently fall back to the system CAs
            // when the operator pinned a specific CA bundle.
            if (!settled) {
              settled = true;
              clearTimeout(timer);
              reject(new Error(`LDAP TLS CA file unreadable (${this.tlsCaFile}): ${err.message}`));
            }
            return;
          }
        }
        this.socket = tls.connect(tlsOptions, onConnect);
      } else {
        this.socket = net.createConnection({ host, port }, onConnect);
      }

      this.socket.on('error', onError);
      this.socket.on('data', chunk => {
        this.buffer = Buffer.concat([this.buffer, chunk]);
        // V30: cap the BER buffer. A hostile/broken server could grow
        // it unboundedly by never completing a message.
        if (this.buffer.length > 16 * 1024 * 1024) {
          const p = this.pending;
          this.pending = null;
          if (p) { clearTimeout(p.timer); p.reject(new Error('LDAP response exceeded 16 MiB cap; aborting.')); }
          this.close();
          return;
        }
        this._drainBuffer();
      });
      this.socket.on('close', () => {
        if (this.pending) {
          const p = this.pending;
          this.pending = null;
          p.reject(new Error('LDAP socket closed unexpectedly'));
        }
      });
    });
  }

  _drainBuffer() {
    while (this.buffer.length > 0) {
      const msgEl = berReadElement(this.buffer, 0);
      if (!msgEl) break;
      this.buffer = this.buffer.subarray(msgEl.nextOffset);

      const children = berReadChildren(msgEl.value);
      if (children.length < 2) continue;
      const opEl = children[1];

      if (!this.pending) continue;

      if (opEl.tag === 0x73 && this.pending.type === 'search') {
        // V18: SearchResultReference (referral). Ignoring referrals
        // silently returned a partial entry set, which the sync
        // reconciler read as "everyone else was removed" and mass-
        // deactivated. Referrals are an error, never partial success.
        const p = this.pending;
        this.pending = null;
        clearTimeout(p.timer);
        p.reject(new Error('LDAP search returned a referral (SearchResultReference); refusing partial results. Configure a search base that does not require referral chasing.'));
        continue;
      }

      if (opEl.tag === 0x61 && this.pending.type === 'bind') {
        // BindResponse [APPLICATION 1]
        const bindChildren = berReadChildren(opEl.value);
        const resultCode = berReadInt(bindChildren[0]);
        const diagnosticMessage = bindChildren[2] ? bindChildren[2].value.toString('utf8') : '';
        const p = this.pending;
        this.pending = null;
        clearTimeout(p.timer);
        p.resolve({ resultCode, diagnosticMessage });
      } else if (opEl.tag === 0x64 && this.pending.type === 'search') {
        // SearchResultEntry [APPLICATION 4]
        const entryChildren = berReadChildren(opEl.value);
        const objectName = entryChildren[0] ? entryChildren[0].value.toString('utf8') : '';
        const attrs = {};
        if (entryChildren[1]) {
          const attrSeqs = berReadChildren(entryChildren[1].value);
          for (const attrSeq of attrSeqs) {
            const parts = berReadChildren(attrSeq.value);
            if (parts.length >= 2) {
              const attrName = parts[0].value.toString('utf8').toLowerCase();
              const valEls = berReadChildren(parts[1].value);
              attrs[attrName] = valEls.map(v => v.value.toString('utf8'));
            }
          }
        }
        if (this.pending.entries.length >= 100000) {
          const p = this.pending;
          this.pending = null;
          clearTimeout(p.timer);
          p.reject(new Error('LDAP search exceeded 100000 entries; aborting.'));
          continue;
        }
        this.pending.entries.push({ dn: objectName, attributes: attrs });
      } else if (opEl.tag === 0x65 && this.pending.type === 'search') {
        // SearchResultDone [APPLICATION 5]
        const doneChildren = berReadChildren(opEl.value);
        const resultCode = berReadInt(doneChildren[0]);
        const p = this.pending;
        this.pending = null;
        clearTimeout(p.timer);
        p.resolve({ resultCode, entries: p.entries });
      }
    }
  }

  bind(bindDN, password) {
    const msgId = this.nextMsgId++;
    const packet = buildBindRequest(msgId, bindDN, password);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending = null;
        reject(new Error('LDAP bind request timed out'));
      }, this.timeoutMs);
      this.pending = { type: 'bind', timer, resolve, reject };
      this.socket.write(packet);
    });
  }

  search(baseDN, filterStr, attributes = [], options = {}) {
    const msgId = this.nextMsgId++;
    const packet = buildSearchRequest(msgId, baseDN, filterStr, attributes, options);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending = null;
        reject(new Error('LDAP search request timed out'));
      }, this.timeoutMs);
      this.pending = { type: 'search', entries: [], timer, resolve, reject };
      this.socket.write(packet);
    });
  }

  close() {
    try {
      if (this.socket && !this.socket.destroyed) {
        const msgId = this.nextMsgId++;
        this.socket.write(buildUnbindRequest(msgId));
        this.socket.end();
        this.socket.destroy();
      }
    } catch {
      // Ignore socket close errors
    }
  }
}

function buildFilterFromTemplate(template, replacements) {
  let out = String(template || '(uid={username})');
  for (const [k, v] of Object.entries(replacements)) {
    const escaped = escapeLdapFilter(v);
    out = out
      .replace(new RegExp(`\\{\\{${k}\\}\\}`, 'g'), escaped)
      .replace(new RegExp(`\\{${k}\\}`, 'g'), escaped);
  }
  return out;
}

/**
 * Authenticate a user against Axonwall's local OpenLDAP directory (or configured LDAPv3 server)
 * and resolve their POSIX group memberships and Vigilante CASL role.
 *
 * @param {string} username
 * @param {string} password
 * @param {Object} [configOverrides]
 */
export async function authenticateLdapUser(username, password, configOverrides = {}) {
  const cleanUser = String(username ?? '').trim();
  const cleanPass = String(password ?? '');

  if (!cleanUser || !cleanPass) {
    return {
      ok: false,
      code: 'INVALID_CREDENTIALS',
      error: 'Username and password are required.'
    };
  }

  const cfg = resolveVigilanteLdapConfig(configOverrides);
  if (!cfg.enabled) {
    return {
      ok: false,
      code: 'LDAP_DISABLED',
      error: 'OpenLDAP authentication is not enabled.'
    };
  }
  // V18: half-configured service bind must fail closed, not silently
  // change the auth path (anonymous/direct-DN) the operator configured.
  if (Boolean(cfg.bindDN) !== Boolean(cfg.bindPassword)) {
    return {
      ok: false,
      code: 'SERVICE_BIND_INCOMPLETE',
      error: 'LDAP bindDN and bindPassword must be configured together.'
    };
  }

  const lookupSession = new MinimalLdapSession(cfg.uri, cfg.timeoutMs, {
    rejectUnauthorized: cfg.tlsRejectUnauthorized,
    caFile: cfg.tlsCaFile
  });
  let userDN = '';
  let displayName = cleanUser;
  let email = undefined;
  let groups = [];

  try {
    await lookupSession.connect();

    // Phase 1: Bind with service account (if configured) and search for the user entry
    if (cfg.bindDN && cfg.bindPassword) {
      const svcBind = await lookupSession.bind(cfg.bindDN, cfg.bindPassword);
      if (svcBind.resultCode !== 0) {
        return {
          ok: false,
          code: 'SERVICE_BIND_FAILED',
          error: `LDAP service account bind failed (code ${svcBind.resultCode}).`
        };
      }

      const userFilter = buildFilterFromTemplate(cfg.userSearchFilter, {
        username: cleanUser,
        uid: cleanUser
      });
      const userSearch = await lookupSession.search(cfg.userSearchBase, userFilter, [
        'uid',
        'cn',
        'displayName',
        'mail',
        'memberOf',
        'pwdAccountLockedTime'
      ]);

      // A failed search is a directory error, not "user not found": fail
      // closed instead of misreporting it (and never read partial entries).
      if (userSearch.resultCode !== 0) {
        return {
          ok: false,
          code: 'LDAP_USER_LOOKUP_FAILED',
          error: `OpenLDAP user lookup failed (code ${userSearch.resultCode}).`
        };
      }

      if (!userSearch.entries || userSearch.entries.length === 0) {
        return {
          ok: false,
          code: 'USER_NOT_FOUND',
          error: `User '${cleanUser}' was not found in OpenLDAP directory.`
        };
      }

      // Ambiguous identity: never silently pick the first of several
      // entries — a duplicate could carry another user's groups/role.
      if (userSearch.entries.length > 1) {
        return {
          ok: false,
          code: 'LDAP_AMBIGUOUS_USER',
          error: `Multiple OpenLDAP entries match '${cleanUser}'; refusing to guess which one to bind.`
        };
      }

      const entry = userSearch.entries[0];
      userDN = entry.dn;
      const attrs = entry.attributes || {};

      if (attrs.pwdaccountlockedtime && attrs.pwdaccountlockedtime.length > 0) {
        return {
          ok: false,
          code: 'ACCOUNT_LOCKED',
          error: `Directory account '${cleanUser}' is locked by OpenLDAP password policy.`
        };
      }

      displayName =
        (attrs.displayname && attrs.displayname[0]) ||
        (attrs.cn && attrs.cn[0]) ||
        cleanUser;
      email = attrs.mail && attrs.mail[0] ? attrs.mail[0] : undefined;

      if (attrs.memberof && attrs.memberof.length > 0) {
        groups.push(...attrs.memberof);
      }
    } else {
      userDN = `uid=${escapeLdapDnValue(cleanUser)},${cfg.userSearchBase}`;
    }

    // Phase 2: Verify user password on a separate LDAP session
    // (same TLS options as the lookup session — otherwise the opt-out /
    // CA-pinned paths would fail here after succeeding above)
    const userSession = new MinimalLdapSession(cfg.uri, cfg.timeoutMs, {
      rejectUnauthorized: cfg.tlsRejectUnauthorized,
      caFile: cfg.tlsCaFile
    });
    try {
      await userSession.connect();
      const userBind = await userSession.bind(userDN, cleanPass);
      if (userBind.resultCode !== 0) {
        return {
          ok: false,
          code: 'INVALID_CREDENTIALS',
          error: 'Invalid OpenLDAP username or password.'
        };
      }
    } finally {
      userSession.close();
    }

    // Phase 3: Query POSIX / groupOfNames memberships in ou=groups,<baseDN>
    const groupFilter = buildFilterFromTemplate(cfg.groupSearchFilter, {
      username: cleanUser,
      uid: cleanUser,
      userDn: userDN,
      dn: userDN
    });
    const groupSearch = await lookupSession.search(cfg.groupSearchBase, groupFilter, ['cn']);
    // A failed group search must fail the login, not silently fall back
    // to whatever memberOf (often nothing) the user entry carried — that
    // failure used to land every valid credential on the viewer role.
    if (groupSearch.resultCode !== 0) {
      return {
        ok: false,
        code: 'LDAP_GROUP_LOOKUP_FAILED',
        error: `OpenLDAP group lookup failed (code ${groupSearch.resultCode}).`
      };
    }
    if (groupSearch.entries && groupSearch.entries.length > 0) {
      for (const ge of groupSearch.entries) {
        const cns = ge.attributes?.cn || [];
        for (const cn of cns) {
          groups.push(cn);
        }
      }
    }

    const dedupGroups = Array.from(
      new Set(
        groups
          .map(g => {
            const rdn = parseLdapDnFirstRdn(String(g).trim());
            return rdn && rdn.attr === 'cn' ? rdn.value : String(g).trim();
          })
          .filter(Boolean)
      )
    );

    const mappedRole = mapLdapGroupsToRole(dedupGroups, cfg.roleMapping, cfg.defaultRole);
    if (!mappedRole) {
      return {
        ok: false,
        code: 'NO_MAPPED_ROLE',
        error: `User '${cleanUser}' does not belong to any authorized Vigilante LDAP group.`
      };
    }

    return {
      ok: true,
      username: cleanUser,
      userDN,
      displayName,
      email,
      groups: dedupGroups,
      role: mappedRole,
      source: cfg.source
    };
  } catch (err) {
    return {
      ok: false,
      code: 'LDAP_UNAVAILABLE',
      error: err?.message || 'Failed to communicate with OpenLDAP server.'
    };
  } finally {
    lookupSession.close();
  }
}

/**
 * Inspect current Vigilante LDAP configuration and optionally probe TCP reachability.
 *
 * @param {Object} [configOverrides]
 */
export async function getVigilanteLdapStatus(configOverrides = {}) {
  const cfg = resolveVigilanteLdapConfig(configOverrides);
  const { host, port } = parseLdapTarget(cfg.uri);

  let reachable = false;
  if (cfg.enabled) {
    reachable = await new Promise(resolve => {
      const sock = net.createConnection({ host, port });
      const timer = setTimeout(() => {
        sock.destroy();
        resolve(false);
      }, 1200);
      sock.on('connect', () => {
        clearTimeout(timer);
        sock.destroy();
        resolve(true);
      });
      sock.on('error', () => {
        clearTimeout(timer);
        sock.destroy();
        resolve(false);
      });
    });
  }

  return {
    enabled: cfg.enabled,
    reachable,
    uri: cfg.uri,
    podUri: cfg.podUri,
    baseDN: cfg.baseDN,
    bindDN: cfg.bindDN,
    hasBindPassword: Boolean(cfg.bindPassword),
    userSearchBase: cfg.userSearchBase,
    groupSearchBase: cfg.groupSearchBase,
    autoProvisionPrincipals: cfg.autoProvisionPrincipals,
    allowLocalBreakGlass: cfg.allowLocalBreakGlass,
    defaultRole: cfg.defaultRole,
    vigilGroup: cfg.vigilGroup,
    tlsRejectUnauthorized: cfg.tlsRejectUnauthorized,
    tlsCaFile: cfg.tlsCaFile,
    roleMapping: cfg.roleMapping,
    source: cfg.source,
    discoveredPath: cfg.discoveredPath
  };
}

function extractCnName(rawGroupValue) {
  const trimmed = String(rawGroupValue || '').trim();
  if (!trimmed) return '';
  const rdn = parseLdapDnFirstRdn(trimmed);
  return rdn && rdn.attr === 'cn' ? rdn.value : trimmed;
}

function extractUsernameFromMemberDn(rawMemberDn) {
  const trimmed = String(rawMemberDn || '').trim();
  if (!trimmed) return '';
  const rdn = parseLdapDnFirstRdn(trimmed);
  // Only uid=/cn= RDNs name a user; other RDN types (ou=, dc=) do not,
  // and must not be mistaken for a username (V31).
  if (rdn && (rdn.attr === 'uid' || rdn.attr === 'cn')) return rdn.value;
  if (rdn) return '';
  return trimmed;
}

function extractMemberUsernamesFromGroupEntry(entry) {
  const attrs = entry?.attributes || {};
  const members = new Set();
  for (const uidVal of attrs.memberuid || []) {
    const clean = String(uidVal || '').trim();
    if (clean) members.add(clean);
  }
  for (const dnVal of [...(attrs.member || []), ...(attrs.uniquemember || [])]) {
    const clean = extractUsernameFromMemberDn(dnVal);
    if (clean) members.add(clean);
  }
  return Array.from(members).sort();
}

async function withAuthenticatedLdapSession(configOverrides, fn) {
  const cfg = resolveVigilanteLdapConfig(configOverrides);
  if (!cfg.enabled) {
    return {
      ok: false,
      code: 'LDAP_DISABLED',
      error: 'OpenLDAP integration is not enabled.'
    };
  }

  // V18: half-configured bind fails closed. Previously bindDN without
  // a password (or vice versa) silently fell back to anonymous search,
  // whose ACL-hidden empty result then mass-deactivated synced users.
  if (Boolean(cfg.bindDN) !== Boolean(cfg.bindPassword)) {
    return {
      ok: false,
      code: 'SERVICE_BIND_INCOMPLETE',
      error: 'LDAP bindDN and bindPassword must be configured together; refusing anonymous fallback.'
    };
  }

  const session = new MinimalLdapSession(cfg.uri, cfg.timeoutMs, {
    rejectUnauthorized: cfg.tlsRejectUnauthorized,
    caFile: cfg.tlsCaFile
  });

  try {
    await session.connect();
    if (cfg.bindDN && cfg.bindPassword) {
      const bindRes = await session.bind(cfg.bindDN, cfg.bindPassword);
      if (bindRes.resultCode !== 0) {
        return {
          ok: false,
          code: 'SERVICE_BIND_FAILED',
          error: `LDAP service account bind failed (code ${bindRes.resultCode}).`
        };
      }
    }
    return await fn(session, cfg);
  } catch (err) {
    return {
      ok: false,
      code: 'LDAP_UNAVAILABLE',
      error: err?.message || 'Failed to communicate with OpenLDAP server.'
    };
  } finally {
    session.close();
  }
}

/**
 * List member usernames (`memberUid` / `member` / `uniqueMember`) of a single OpenLDAP group.
 *
 * @param {string} [groupName]
 * @param {Object} [configOverrides]
 */
export async function listLdapGroupMembers(groupName = DEFAULT_VIGIL_GROUP, configOverrides = {}) {
  const cleanGroup = String(groupName || DEFAULT_VIGIL_GROUP).trim();
  if (!cleanGroup) {
    return {
      ok: false,
      code: 'INVALID_GROUP',
      error: 'Group name is required.'
    };
  }

  return withAuthenticatedLdapSession(configOverrides, async (session, cfg) => {
    const groupRes = await session.search(
      cfg.groupSearchBase,
      `(cn=${escapeLdapFilter(cleanGroup)})`,
      ['cn', 'memberUid', 'member', 'uniqueMember'],
      { sizeLimit: 0 }
    );
    if (groupRes.resultCode !== 0) {
      return {
        ok: false,
        code: 'LDAP_GROUP_LOOKUP_FAILED',
        error: `OpenLDAP group lookup failed (code ${groupRes.resultCode}).`
      };
    }

    const members = new Set();
    for (const entry of groupRes.entries || []) {
      for (const member of extractMemberUsernamesFromGroupEntry(entry)) {
        members.add(member);
      }
    }

    return {
      ok: true,
      group: cleanGroup,
      found: (groupRes.entries || []).length > 0,
      members: Array.from(members).sort(),
      source: cfg.source
    };
  });
}

/**
 * Enumerate OpenLDAP users, password-policy lock state, and group memberships
 * for Vigil SOC SCIM 2.0 directory synchronization.
 *
 * @param {Object} [configOverrides]
 */
export async function listLdapUsersForVigilSync(configOverrides = {}) {
  return withAuthenticatedLdapSession(configOverrides, async (session, cfg) => {
    const vigilGroup = cfg.vigilGroup || DEFAULT_VIGIL_GROUP;

    const groupRes = await session.search(
      cfg.groupSearchBase,
      '(cn=*)',
      ['cn', 'memberUid', 'member', 'uniqueMember'],
      { sizeLimit: 0 }
    );
    if (groupRes.resultCode !== 0) {
      return {
        ok: false,
        code: 'LDAP_GROUP_LOOKUP_FAILED',
        error: `OpenLDAP group enumeration failed (code ${groupRes.resultCode}).`
      };
    }

    // V24/V31: group CNs and member uids match case-insensitively
    // (LDAP caseIgnoreMatch). Keying by exact case meant a CN case
    // difference ('Vigil' vs 'vigil') silently emptied the group.
    // Canonical CN (first-seen spelling) is preserved for output.
    const groupMembersMap = new Map(); // lowerCn -> { cn, members:Set<lowerUid>, memberNames:Map<lowerUid,uid> }
    const ensureGroup = (cn) => {
      const key = cn.toLowerCase();
      if (!groupMembersMap.has(key)) {
        groupMembersMap.set(key, { cn, members: new Set(), memberNames: new Map() });
      }
      return groupMembersMap.get(key);
    };
    const addMember = (group, uid) => {
      const key = uid.toLowerCase();
      group.members.add(key);
      if (!group.memberNames.has(key)) group.memberNames.set(key, uid);
    };
    for (const entry of groupRes.entries || []) {
      const cn = entry.attributes?.cn?.[0] ? String(entry.attributes.cn[0]).trim() : '';
      if (!cn) continue;
      const group = ensureGroup(cn);
      for (const m of extractMemberUsernamesFromGroupEntry(entry)) {
        addMember(group, m);
      }
    }

    const userRes = await session.search(
      cfg.userSearchBase,
      '(uid=*)',
      ['uid', 'cn', 'displayName', 'mail', 'memberOf', 'pwdAccountLockedTime', 'nsAccountLock', 'shadowExpire'],
      { sizeLimit: 0 }
    );
    if (userRes.resultCode !== 0) {
      return {
        ok: false,
        code: 'LDAP_USER_LOOKUP_FAILED',
        error: `OpenLDAP user enumeration failed (code ${userRes.resultCode}).`
      };
    }

    const users = [];
    const seenUids = new Map(); // lowerUid -> dn (V31 duplicate detection)
    for (const entry of userRes.entries || []) {
      const attrs = entry.attributes || {};
      const uid = attrs.uid?.[0] ? String(attrs.uid[0]).trim() : '';
      if (!uid) continue;
      // V31: duplicate uids (case-insensitive) silently overwrote each
      // other downstream, inheriting the other entry's groups/roles.
      const uidKey = uid.toLowerCase();
      if (seenUids.has(uidKey)) {
        return {
          ok: false,
          code: 'LDAP_DUPLICATE_UID',
          error: `Duplicate LDAP uid '${uid}' (${seenUids.get(uidKey)} and ${entry.dn}); refusing to sync ambiguous identities.`
        };
      }
      seenUids.set(uidKey, entry.dn);

      const userGroups = new Set();
      for (const mo of attrs.memberof || []) {
        const cn = extractCnName(mo);
        if (cn) {
          const group = ensureGroup(cn);
          userGroups.add(group.cn);
          addMember(group, uid);
        }
      }
      for (const group of groupMembersMap.values()) {
        if (group.members.has(uidKey)) {
          userGroups.add(group.cn);
        }
      }

      const displayName =
        (attrs.displayname && attrs.displayname[0]) ||
        (attrs.cn && attrs.cn[0]) ||
        uid;
      const email = attrs.mail && attrs.mail[0] ? String(attrs.mail[0]).trim() : '';
      // Locked/disabled: ppolicy lock, 389-ds nsAccountLock, or an
      // expired shadow account all mean "not an active user" (V31).
      const locked = Boolean(
        (attrs.pwdaccountlockedtime && attrs.pwdaccountlockedtime.length > 0) ||
        String(attrs.nsaccountlock?.[0] || '').trim().toLowerCase() === 'true' ||
        (attrs.shadowexpire?.[0] !== undefined &&
          Number(attrs.shadowexpire[0]) > 0 &&
          Number(attrs.shadowexpire[0]) * 86400000 < Date.now())
      );
      const groups = Array.from(userGroups).sort();

      users.push({
        username: uid,
        dn: entry.dn,
        displayName: String(displayName).trim() || uid,
        email,
        locked,
        groups,
        inVigilGroup: groups.some(g => g.toLowerCase() === vigilGroup.toLowerCase())
      });
    }

    users.sort((a, b) => a.username.localeCompare(b.username));

    const groupsObj = {};
    for (const group of groupMembersMap.values()) {
      groupsObj[group.cn] = Array.from(group.members)
        .map(k => group.memberNames.get(k) || k)
        .sort();
    }
    const vigilGroupEntry = groupMembersMap.get(vigilGroup.toLowerCase());

    return {
      ok: true,
      baseDN: cfg.baseDN,
      vigilGroup,
      vigilGroupFound: Boolean(vigilGroupEntry),
      users,
      vigilMembers: vigilGroupEntry
        ? Array.from(vigilGroupEntry.members).map(k => vigilGroupEntry.memberNames.get(k) || k).sort()
        : [],
      groups: groupsObj,
      source: cfg.source
    };
  });
}
