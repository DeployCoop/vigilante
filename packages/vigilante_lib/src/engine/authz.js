import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import { load as yamlLoad, dump as yamlDump } from 'js-yaml';
import { z } from 'zod';
import { AbilityBuilder, createMongoAbility } from '@casl/ability';
import { getVigilanteAuthzFile } from './config.js';

export const PERMISSIONS = [
  'cluster:read',
  'cluster:write',
  'modules:read',
  'modules:deploy',
  'scans:read',
  'scans:run',
  'telemetry:read',
  'telemetry:write',
  'forensics:read',
  'forensics:run',
  'simulations:run',
  'ctf:read',
  'ctf:manage',
  // ARTEX launches autonomous pentests: dedicated permissions, granted only
  // via owner/admin role expansion below. Never add to operator/webhook/viewer.
  'artex:run',
  'artex:auto',
  'users:manage_permissions'
];

export const ROLES = ['owner', 'admin', 'operator', 'viewer', 'webhook'];
export const PRINCIPAL_KINDS = ['human', 'service'];

export const ROLE_PERMISSIONS = {
  owner: [...PERMISSIONS],
  admin: PERMISSIONS.filter(p => p !== 'users:manage_permissions'),
  operator: [
    'cluster:read',
    'modules:read',
    'modules:deploy',
    'scans:read',
    'scans:run',
    'telemetry:read',
    'telemetry:write',
    'forensics:read',
    'forensics:run',
    'simulations:run',
    'ctf:read',
    'ctf:manage'
  ],
  viewer: [
    'cluster:read',
    'modules:read',
    'scans:read',
    'telemetry:read',
    'forensics:read',
    'ctf:read'
  ],
  webhook: ['simulations:run', 'scans:run']
};

export const PERMISSION_SUBJECT = {
  'cluster:read': 'Cluster',
  'cluster:write': 'Cluster',
  'modules:read': 'Module',
  'modules:deploy': 'Module',
  'scans:read': 'Scan',
  'scans:run': 'Scan',
  'telemetry:read': 'Telemetry',
  'telemetry:write': 'Telemetry',
  'forensics:read': 'Forensics',
  'forensics:run': 'Forensics',
  'simulations:run': 'Simulation',
  'ctf:read': 'Ctf',
  'ctf:manage': 'Ctf',
  'artex:run': 'Artex',
  'artex:auto': 'Artex',
  'users:manage_permissions': 'User'
};

export const TOKEN_PREFIX = 'vig_';
export const SESSION_TTL_MS = 12 * 60 * 60 * 1000; // 12 hours
export const MAX_SESSIONS_PER_PRINCIPAL = 10;
export const MIN_PASSWORD_LENGTH = 12;

export class AuthzInvariantError extends Error {
  constructor(message) {
    super(message);
    this.name = 'AuthzInvariantError';
  }
}

export const GrantScopeSchema = z.object({
  moduleId: z.string().optional(),
  namespace: z.string().optional(),
  clusterName: z.string().optional()
}).strict();

export const GrantContextSchema = z.object({
  notBefore: z.string().datetime().optional(),
  notAfter: z.string().datetime().optional(),
  source: z.enum(['loopback', 'any']).optional(),
  authMethod: z.enum(['session', 'token', 'oidc', 'ldap', 'any']).optional()
}).strict();

export const GrantSchema = z.object({
  permission: z.enum(PERMISSIONS),
  scope: GrantScopeSchema.optional(),
  context: GrantContextSchema.optional()
});

export const PrincipalSchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1),
  kind: z.enum(PRINCIPAL_KINDS),
  role: z.enum(ROLES),
  tokenHash: z.string().optional(),
  oidcSubject: z.string().optional(),
  ldapUid: z.string().optional(),
  ldapGroups: z.array(z.string()).optional(),
  disabled: z.boolean().default(false),
  grants: z.array(GrantSchema).default([]),
  revocations: z.array(z.enum(PERMISSIONS)).default([]),
  createdAt: z.string().datetime(),
  updatedAt: z.string().datetime()
});

export const SessionSchema = z.object({
  idHash: z.string().min(1),
  principalId: z.string().min(1),
  createdAt: z.string().datetime(),
  expiresAt: z.string().datetime()
});

export const AuthzStoreSchema = z.object({
  version: z.literal(1),
  principals: z.array(PrincipalSchema).default([]),
  sessions: z.array(SessionSchema).default([]),
  ldap: z.record(z.any()).optional()
});

/**
 * Generate a random API token
 */
export function generateToken() {
  return `${TOKEN_PREFIX}${crypto.randomBytes(32).toString('base64url')}`;
}

export const BOOTSTRAP_OWNER_ID = 'bootstrap-owner';

/**
 * Constant-time string comparison (no exception on length mismatch).
 */
function timingSafeEqualString(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

// ---------------------------------------------------------------------------
// Loopback bootstrap token (R03)
// ---------------------------------------------------------------------------
// The web loopback bootstrap (POST /api/authz/init on an empty store) is
// gated by a one-time proof: the server mints a random token while the store
// is empty and logs it prominently once, or uses an operator-configured
// VIGILANTE_BOOTSTRAP_TOKEN (never logged). The token is honored only while
// the store is empty — the init route gates on that — so it expires the
// moment the first owner exists; consumeBootstrapToken() clears the minted
// token after a successful init as belt-and-braces. The CLI
// (`vigilante authz init`) runs on the host itself and is not gated by this
// token; only the web loopback path is.
let bootstrapToken = null;
let bootstrapTokenLogged = false;

export function getBootstrapToken() {
  const envToken = process.env.VIGILANTE_BOOTSTRAP_TOKEN;
  if (envToken && envToken.trim()) {
    return { token: envToken.trim(), generated: false };
  }
  if (!bootstrapToken) {
    bootstrapToken = crypto.randomBytes(32).toString('base64url');
    if (!bootstrapTokenLogged) {
      bootstrapTokenLogged = true;
      console.warn(
        '[authz] BOOTSTRAP TOKEN (single-use, authz store is empty): ' +
          bootstrapToken +
          ' — present it as bootstrapToken to POST /api/authz/init from the local board. ' +
          'It expires once the first owner is created; do not share it.'
      );
    }
  }
  return { token: bootstrapToken, generated: true };
}

export function verifyBootstrapToken(candidate) {
  if (!candidate || typeof candidate !== 'string') return false;
  const { token } = getBootstrapToken();
  return timingSafeEqualString(candidate, token);
}

/**
 * Clear the minted bootstrap token (after a successful init). An
 * operator-configured VIGILANTE_BOOTSTRAP_TOKEN is configuration, not a
 * minted secret, so there is nothing to clear for it.
 */
export function consumeBootstrapToken() {
  bootstrapToken = null;
}

/**
 * Materialize the synthetic bootstrap-owner principal (R26) so the
 * VIGILANTE_API_TOKEN break-glass path can create a real session: the
 * principal must exist in the store for createSession() and decide() to
 * accept it. No tokenHash is set — the API token itself is the credential,
 * checked explicitly by callers. Safe to call repeatedly: returns the
 * existing principal when present.
 */
export async function ensureBootstrapOwnerPrincipal(filePath = getVigilanteAuthzFile()) {
  const loaded = loadAuthzStore(filePath);
  if (loaded.state !== 'ready' || !loaded.store) {
    throw new Error('Authz store not ready to create bootstrap owner');
  }
  const store = loaded.store;
  const existing = store.principals.find(p => p.id === BOOTSTRAP_OWNER_ID);
  if (existing) return existing;

  const now = new Date().toISOString();
  const principal = {
    id: BOOTSTRAP_OWNER_ID,
    name: 'Bootstrap Owner (VIGILANTE_API_TOKEN)',
    kind: 'service',
    role: 'owner',
    disabled: false,
    grants: [],
    revocations: [],
    createdAt: now,
    updatedAt: now
  };
  store.principals.push(principal);
  await saveAuthzStore(store, filePath);
  return principal;
}

/**
 * Hash token using SHA-256
 */
export function hashToken(token) {
  return `sha256:${crypto.createHash('sha256').update(token).digest('hex')}`;
}

/**
 * Hash human-chosen password using scrypt
 */
export function hashPassword(password) {
  if (typeof password !== 'string' || password.length < MIN_PASSWORD_LENGTH) {
    throw new Error(`Password must be at least ${MIN_PASSWORD_LENGTH} characters`);
  }
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64);
  return `scrypt:${salt}:${derived.toString('hex')}`;
}

/**
 * Constant-time verification of password or token against stored tokenHash
 */
export function verifyPasswordOrToken(secret, tokenHash) {
  if (!secret || !tokenHash || typeof secret !== 'string' || typeof tokenHash !== 'string') {
    return false;
  }
  try {
    if (tokenHash.startsWith('sha256:')) {
      const computed = hashToken(secret);
      const a = Buffer.from(computed);
      const b = Buffer.from(tokenHash);
      if (a.length !== b.length) return false;
      return crypto.timingSafeEqual(a, b);
    }
    if (tokenHash.startsWith('scrypt:')) {
      const parts = tokenHash.split(':');
      if (parts.length !== 3) return false;
      const [, salt, expectedHashHex] = parts;
      const derived = crypto.scryptSync(secret, salt, 64);
      const a = Buffer.from(derived.toString('hex'));
      const b = Buffer.from(expectedHashHex);
      if (a.length !== b.length) return false;
      return crypto.timingSafeEqual(a, b);
    }
  } catch {
    return false;
  }
  return false;
}

/**
 * Resolve principal by API token or password.
 *
 * Cost note (R24): sha256 token hashes compare directly — one hash of the
 * presented secret, no per-principal crypto. Only scrypt password hashes
 * need the expensive loop, and only over scrypt-hashed principals.
 * Ordering caveat: if the same secret were stored for two principals, one
 * as a sha256 token and one as a scrypt password, the sha256 principal wins
 * regardless of store order (previously the earliest in store order won).
 * Duplicate secrets across principals are a misconfiguration; the common
 * cases (distinct token / distinct password) are unaffected.
 */
export function resolvePrincipalByToken(store, rawSecret) {
  if (!rawSecret || !store || !Array.isArray(store.principals)) {
    return null;
  }
  const computed = hashToken(rawSecret);
  for (const p of store.principals) {
    if (!p.tokenHash || !p.tokenHash.startsWith('sha256:')) continue;
    if (timingSafeEqualString(computed, p.tokenHash)) return p;
  }
  for (const p of store.principals) {
    if (!p.tokenHash || !p.tokenHash.startsWith('scrypt:')) continue;
    if (verifyPasswordOrToken(rawSecret, p.tokenHash)) return p;
  }
  return null;
}

/**
 * In-memory cache for authz.yaml
 */
let cachedStore = null;
let cachedMtimeMs = 0;
let cachedSize = 0;
let cachedFilePath = '';
let warnedAuthzDisabled = false;

export function invalidateAuthzCache() {
  cachedStore = null;
  cachedMtimeMs = 0;
  cachedSize = 0;
  cachedFilePath = '';
}

/**
 * Load authz store from file.
 * Returns { state: 'disabled' | 'invalid' | 'ready', store?, error? }
 */
export function loadAuthzStore(filePath = getVigilanteAuthzFile(), { forceReload = false } = {}) {
  const envDisabled = process.env.VIGILANTE_AUTHZ === 'off' || process.env.VIGILANTE_AUTHZ === '0';
  if (envDisabled) {
    // R22: the off switch must never be silent. Warn prominently once per
    // process; the web layer additionally audits every allow_disabled
    // decision (see shouldAudit in apps/web/src/lib/authz.ts).
    if (!warnedAuthzDisabled) {
      warnedAuthzDisabled = true;
      console.warn(
        '[authz] SECURITY WARNING: VIGILANTE_AUTHZ=off — authorization is DISABLED. ' +
          'Every request is allowed without authentication. ' +
          'Remove VIGILANTE_AUTHZ=off to re-enable authorization.'
      );
    }
    return { state: 'disabled', store: { version: 1, principals: [], sessions: [] } };
  }

  try {
    if (!fsSync.existsSync(filePath)) {
      invalidateAuthzCache();
      return { state: 'ready', store: { version: 1, principals: [], sessions: [] } };
    }

    const stats = fsSync.statSync(filePath);
    if (!forceReload && cachedStore && cachedFilePath === filePath && cachedMtimeMs === stats.mtimeMs && cachedSize === stats.size) {
      return { state: 'ready', store: cachedStore };
    }

    const raw = fsSync.readFileSync(filePath, 'utf8');
    const parsed = yamlLoad(raw);
    const validated = AuthzStoreSchema.parse(parsed || { version: 1, principals: [], sessions: [] });

    // Prune expired sessions in memory
    const now = Date.now();
    validated.sessions = validated.sessions.filter(s => new Date(s.expiresAt).getTime() > now);

    cachedStore = validated;
    cachedMtimeMs = stats.mtimeMs;
    cachedSize = stats.size;
    cachedFilePath = filePath;

    return { state: 'ready', store: validated };
  } catch (err) {
    invalidateAuthzCache();
    return { state: 'invalid', error: err.message };
  }
}


/**
 * Save authz store to file atomically with 0600 mode
 */
export async function saveAuthzStore(store, filePath = getVigilanteAuthzFile()) {
  const validated = AuthzStoreSchema.parse(store);
  const dir = path.dirname(filePath);
  await fs.mkdir(dir, { recursive: true, mode: 0o700 });

  const now = Date.now();
  validated.sessions = validated.sessions.filter(s => new Date(s.expiresAt).getTime() > now);

  const tmpPath = `${filePath}.tmp.${crypto.randomBytes(6).toString('hex')}`;
  const yamlStr = yamlDump(validated, { indent: 2, lineWidth: -1 });

  await fs.writeFile(tmpPath, yamlStr, { encoding: 'utf8', mode: 0o600 });
  await fs.rename(tmpPath, filePath);
  await fs.chmod(filePath, 0o600);

  const stats = await fs.stat(filePath);
  cachedStore = validated;
  cachedMtimeMs = stats.mtimeMs;
  cachedFilePath = filePath;
}

/**
 * Ensure at least one active owner remains
 */
export function assertNotLastOwner(store, targetPrincipalId, actionDescription) {
  const activeOwners = (store.principals || []).filter(p => p.role === 'owner' && !p.disabled);
  if (activeOwners.length === 1 && activeOwners[0].id === targetPrincipalId) {
    throw new AuthzInvariantError(
      `Cannot ${actionDescription}: principal '${targetPrincipalId}' is the last active owner.`
    );
  }
}

/**
 * Create a new browser session for a principal
 */
export async function createSession(principalId, filePath = getVigilanteAuthzFile()) {
  const loaded = loadAuthzStore(filePath);
  if (loaded.state !== 'ready' || !loaded.store) {
    throw new Error('Authz store not ready to create session');
  }
  const store = loaded.store;
  const p = store.principals.find(x => x.id === principalId);
  if (!p) throw new Error(`Principal ${principalId} not found`);
  if (p.disabled) throw new Error(`Principal ${principalId} is disabled`);

  const rawSessionToken = `${TOKEN_PREFIX}sess_${crypto.randomBytes(32).toString('base64url')}`;
  const idHash = hashToken(rawSessionToken);

  const now = new Date();
  const expiresAt = new Date(now.getTime() + SESSION_TTL_MS);

  // Prune existing sessions for this principal to MAX_SESSIONS_PER_PRINCIPAL - 1
  const others = store.sessions.filter(s => s.principalId !== principalId);
  const mine = store.sessions
    .filter(s => s.principalId === principalId && new Date(s.expiresAt).getTime() > now.getTime())
    .sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime())
    .slice(0, MAX_SESSIONS_PER_PRINCIPAL - 1);

  mine.push({
    idHash,
    principalId,
    createdAt: now.toISOString(),
    expiresAt: expiresAt.toISOString()
  });

  store.sessions = [...others, ...mine];
  await saveAuthzStore(store, filePath);

  return { sessionToken: rawSessionToken, expiresAt };
}

/**
 * Resolve principal from raw session token
 */
export function resolvePrincipalBySession(store, rawSessionToken) {
  if (!rawSessionToken || !store || !Array.isArray(store.sessions)) {
    return { principal: null, expired: false };
  }
  const idHash = hashToken(rawSessionToken);
  const now = Date.now();

  const session = store.sessions.find(s => s.idHash === idHash);
  if (!session) {
    return { principal: null, expired: false };
  }

  if (new Date(session.expiresAt).getTime() <= now) {
    return { principal: null, expired: true, principalId: session.principalId };
  }

  const p = store.principals.find(x => x.id === session.principalId);
  return { principal: p || null, expired: false };
}

/**
 * Revoke a session token
 */
export async function revokeSession(rawSessionToken, filePath = getVigilanteAuthzFile()) {
  const loaded = loadAuthzStore(filePath);
  if (loaded.state !== 'ready' || !loaded.store) return;
  const idHash = hashToken(rawSessionToken);
  const before = loaded.store.sessions.length;
  loaded.store.sessions = loaded.store.sessions.filter(s => s.idHash !== idHash);
  if (loaded.store.sessions.length !== before) {
    await saveAuthzStore(loaded.store, filePath);
  }
}

/**
 * Convert internal principal to public representation
 */
export function toPublicPrincipal(p) {
  return {
    id: p.id,
    name: p.name,
    kind: p.kind,
    role: p.role,
    oidcSubject: p.oidcSubject,
    ldapUid: p.ldapUid,
    ldapGroups: p.ldapGroups || [],
    disabled: p.disabled,
    grants: p.grants || [],
    revocations: p.revocations || [],
    hasToken: Boolean(p.tokenHash),
    createdAt: p.createdAt,
    updatedAt: p.updatedAt
  };
}

/**
 * Find a principal by LDAP UID (case-insensitive)
 */
export function findPrincipalByLdapUid(store, ldapUid) {
  if (!store || !Array.isArray(store.principals) || !ldapUid) return null;
  const target = String(ldapUid).trim().toLowerCase();
  if (!target) return null;
  return (
    store.principals.find(p => p.ldapUid && String(p.ldapUid).trim().toLowerCase() === target) ||
    null
  );
}

/**
 * Synchronize (JIT auto-provision or update) an authenticated OpenLDAP user into authz.yaml.
 * Preserves existing custom grants, revocations, tokenHash, and the last-active-owner invariant.
 */
export async function syncLdapPrincipal(
  authResult,
  { autoProvision = true } = {},
  filePath = getVigilanteAuthzFile()
) {
  if (!authResult || !authResult.ok || !authResult.username) {
    throw new Error('Cannot sync unauthenticated LDAP result');
  }

  const loaded = loadAuthzStore(filePath);
  if (loaded.state !== 'ready' || !loaded.store) {
    throw new Error('Authz store invalid or unreadable');
  }

  const store = loaded.store;
  const uid = String(authResult.username).trim();
  const mappedRole = ROLES.includes(authResult.role) ? authResult.role : 'viewer';
  const groups = Array.isArray(authResult.groups) ? authResult.groups : [];
  const now = new Date().toISOString();

  let existing = findPrincipalByLdapUid(store, uid);
  if (!existing) {
    existing =
      store.principals.find(
        p => !p.ldapUid && p.kind === 'human' && p.name.toLowerCase() === uid.toLowerCase()
      ) || null;
  }

  if (existing) {
    if (existing.disabled) {
      throw new Error(`Principal '${existing.name}' is disabled.`);
    }

    // Protect last active owner from demotion
    let nextRole = mappedRole;
    if (existing.role === 'owner' && mappedRole !== 'owner') {
      const activeOwners = store.principals.filter(p => p.role === 'owner' && !p.disabled);
      if (activeOwners.length <= 1) {
        nextRole = 'owner';
      }
    }

    existing.ldapUid = uid;
    existing.ldapGroups = groups;
    existing.role = nextRole;
    existing.updatedAt = now;

    await saveAuthzStore(store, filePath);
    return existing;
  }

  if (!autoProvision) {
    return null;
  }

  // If store has no principals yet, ensure the first provisioned admin/owner or initial user works seamlessly
  const id = `user_${crypto.randomBytes(6).toString('hex')}`;
  const newPrincipal = {
    id,
    name: authResult.displayName || uid,
    kind: 'human',
    role: mappedRole,
    ldapUid: uid,
    ldapGroups: groups,
    disabled: false,
    grants: [],
    revocations: [],
    createdAt: now,
    updatedAt: now
  };

  store.principals.push(newPrincipal);
  await saveAuthzStore(store, filePath);
  return newPrincipal;
}

/**
 * Initialize owner principal (first bootstrap)
 * @param {Object} options
 * @param {string} [options.name='Owner']
 * @param {string} [options.password] - Custom password; takes precedence over token
 * @param {string} [options.token] - Custom API token; a random one is generated when neither is given
 */
export async function initOwner({ name = 'Owner', password, token }, filePath = getVigilanteAuthzFile()) {
  const loaded = loadAuthzStore(filePath);
  if (loaded.state !== 'ready' || !loaded.store) {
    throw new Error('Authz store invalid or unreadable');
  }
  const store = loaded.store;
  if (store.principals.length > 0) {
    throw new AuthzInvariantError('Authz already initialized with existing principals.');
  }

  const id = `user_${crypto.randomBytes(6).toString('hex')}`;
  const now = new Date().toISOString();

  let secretToReturn = '';
  let tokenHash = '';
  let isCustomPassword = false;

  if (password && password.trim()) {
    tokenHash = hashPassword(password.trim());
    secretToReturn = password.trim();
    isCustomPassword = true;
  } else if (token && token.trim()) {
    secretToReturn = token.trim();
    tokenHash = hashToken(secretToReturn);
  } else {
    secretToReturn = generateToken();
    tokenHash = hashToken(secretToReturn);
  }

  const owner = {
    id,
    name,
    kind: 'human',
    role: 'owner',
    tokenHash,
    disabled: false,
    grants: [],
    revocations: [],
    createdAt: now,
    updatedAt: now
  };

  store.principals = [owner];
  await saveAuthzStore(store, filePath);

  return {
    principal: toPublicPrincipal(owner),
    secret: secretToReturn,
    isCustomPassword
  };
}

/**
 * Add a new principal
 */
export async function addPrincipal(
  { name, kind = 'human', role = 'viewer', oidcSubject = undefined, ldapUid = undefined, ldapGroups = undefined, grants = [], revocations = [] },
  filePath = getVigilanteAuthzFile()
) {
  const loaded = loadAuthzStore(filePath);
  if (loaded.state !== 'ready' || !loaded.store) throw new Error('Authz store not ready');
  const store = loaded.store;

  const id = `${kind === 'service' ? 'svc' : 'user'}_${crypto.randomBytes(6).toString('hex')}`;
  const token = generateToken();
  const tokenHash = hashToken(token);
  const now = new Date().toISOString();

  const newP = {
    id,
    name,
    kind,
    role,
    tokenHash,
    oidcSubject: oidcSubject || undefined,
    ldapUid: ldapUid ? String(ldapUid).trim() : undefined,
    ldapGroups: Array.isArray(ldapGroups) ? ldapGroups : undefined,
    disabled: false,
    grants,
    revocations,
    createdAt: now,
    updatedAt: now
  };

  store.principals.push(newP);
  await saveAuthzStore(store, filePath);

  return {
    principal: toPublicPrincipal(newP),
    token
  };
}

/**
 * Update a principal
 */
export async function updatePrincipal(id, patch, filePath = getVigilanteAuthzFile()) {
  const loaded = loadAuthzStore(filePath);
  if (loaded.state !== 'ready' || !loaded.store) throw new Error('Authz store not ready');
  const store = loaded.store;

  const p = store.principals.find(x => x.id === id);
  if (!p) throw new Error(`Principal ${id} not found`);

  if (patch.disabled === true) {
    assertNotLastOwner(store, id, 'disable principal');
  }
  if (patch.role && patch.role !== 'owner' && p.role === 'owner') {
    assertNotLastOwner(store, id, 'change role away from owner');
  }

  if (patch.name !== undefined) p.name = patch.name;
  if (patch.role !== undefined) p.role = patch.role;
  if (patch.disabled !== undefined) p.disabled = patch.disabled;
  if (patch.oidcSubject !== undefined) p.oidcSubject = patch.oidcSubject || undefined;
  if (patch.ldapUid !== undefined) p.ldapUid = patch.ldapUid ? String(patch.ldapUid).trim() : undefined;
  if (patch.ldapGroups !== undefined) p.ldapGroups = Array.isArray(patch.ldapGroups) ? patch.ldapGroups : undefined;
  if (patch.grants !== undefined) p.grants = patch.grants;
  if (patch.revocations !== undefined) p.revocations = patch.revocations;
  p.updatedAt = new Date().toISOString();

  await saveAuthzStore(store, filePath);
  return toPublicPrincipal(p);
}

/**
 * Remove a principal
 */
export async function removePrincipal(id, filePath = getVigilanteAuthzFile()) {
  const loaded = loadAuthzStore(filePath);
  if (loaded.state !== 'ready' || !loaded.store) throw new Error('Authz store not ready');
  const store = loaded.store;

  assertNotLastOwner(store, id, 'delete principal');

  const before = store.principals.length;
  store.principals = store.principals.filter(x => x.id !== id);
  store.sessions = store.sessions.filter(s => s.principalId !== id);

  if (store.principals.length === before) {
    throw new Error(`Principal ${id} not found`);
  }

  await saveAuthzStore(store, filePath);
}

/**
 * Rotate principal token or set password
 */
export async function rotatePrincipalToken(id, { password } = {}, filePath = getVigilanteAuthzFile()) {
  const loaded = loadAuthzStore(filePath);
  if (loaded.state !== 'ready' || !loaded.store) throw new Error('Authz store not ready');
  const store = loaded.store;

  const p = store.principals.find(x => x.id === id);
  if (!p) throw new Error(`Principal ${id} not found`);

  let secretToReturn = '';
  let tokenHash = '';
  let isCustomPassword = false;

  if (password && password.trim()) {
    tokenHash = hashPassword(password.trim());
    secretToReturn = password.trim();
    isCustomPassword = true;
  } else {
    secretToReturn = generateToken();
    tokenHash = hashToken(secretToReturn);
  }

  p.tokenHash = tokenHash;
  p.updatedAt = new Date().toISOString();

  // Invalidate existing sessions for this principal on credential rotation
  store.sessions = store.sessions.filter(s => s.principalId !== id);

  await saveAuthzStore(store, filePath);

  return { secret: secretToReturn, isCustomPassword };
}

/**
 * Build CASL MongoAbility for principal rules
 */
export function buildAbilityFor(principal) {
  const { can, cannot, build } = new AbilityBuilder(createMongoAbility);

  if (!principal || principal.disabled) {
    return build();
  }

  if (principal.role === 'owner') {
    can('manage', 'all');
  } else {
    // Role default permissions
    const defaults = ROLE_PERMISSIONS[principal.role] || [];
    for (const perm of defaults) {
      const subject = PERMISSION_SUBJECT[perm];
      const [, action] = perm.split(':');
      if (subject && action) {
        can(action, subject);
      }
    }
  }

  // Explicit grants
  if (Array.isArray(principal.grants)) {
    for (const grant of principal.grants) {
      const subject = PERMISSION_SUBJECT[grant.permission];
      const [, action] = grant.permission.split(':');
      if (!subject || !action) continue;

      if (grant.scope && Object.keys(grant.scope).length > 0) {
        can(action, subject, grant.scope);
      } else {
        can(action, subject);
      }
    }
  }

  // Explicit revocations
  if (Array.isArray(principal.revocations)) {
    for (const rev of principal.revocations) {
      const subject = PERMISSION_SUBJECT[rev];
      const [, action] = rev.split(':');
      if (subject && action) {
        cannot(action, subject);
      }
    }
  }

  return build();
}

/**
 * Check if request context satisfies grant context conditions
 */
export function matchesGrantContext(grantContext, reqContext = {}) {
  if (!grantContext) return true;
  const now = Date.now();

  if (grantContext.notBefore && new Date(grantContext.notBefore).getTime() > now) {
    return false;
  }
  if (grantContext.notAfter && new Date(grantContext.notAfter).getTime() < now) {
    return false;
  }
  if (grantContext.source && grantContext.source !== 'any') {
    if (grantContext.source === 'loopback' && reqContext.source !== 'loopback') {
      return false;
    }
  }
  if (grantContext.authMethod && grantContext.authMethod !== 'any') {
    if (grantContext.authMethod !== reqContext.authMethod) {
      return false;
    }
  }
  return true;
}

/**
 * Authoritative single decision function: decide(...)
 *
 * Evaluation order:
 * 1. Store disabled (VIGILANTE_AUTHZ=off/0) -> allow_disabled
 * 2. Store invalid -> deny_invalid_store (fail closed)
 * 3. Store empty & loopback caller -> allow_local_board (zero friction initial dev)
 * 4. Store empty & non-loopback -> deny_unauthenticated
 * 5. Unauthenticated / unknown principal -> deny_unauthenticated / deny_unknown_principal
 * 6. Disabled principal -> deny_disabled_principal
 * 7. Explicit revocation -> deny_revoked
 * 8. Owner role -> allow_owner
 * 8b. Scoped grants govern -> if the principal holds any explicit grant for
 *     this permission with a non-empty scope, role defaults do NOT apply:
 *     the scope decides (allow_explicit_grant / deny_scope). A missing or
 *     empty target denies (deny_scope) — the route cannot prove the resource
 *     is in scope.
 * 9. Role default permissions -> allow_role_default
 * 10. Explicit grant (unscoped) -> allow_explicit_grant (or deny_context)
 * 11. Fallback -> deny_missing_grant
 */
export function decide(loadedStore, principal, permission, target = {}, opts = {}) {
  const reqContext = {
    source: opts.source || 'any',
    authMethod: opts.authMethod || 'any',
    ...opts.context
  };

  // 1. Authz store disabled
  if (loadedStore.state === 'disabled') {
    return { allowed: true, reason: 'allow_disabled' };
  }

  // 2. Authz store corrupt / invalid -> Fail closed!
  if (loadedStore.state === 'invalid') {
    return { allowed: false, reason: 'deny_invalid_store' };
  }

  const store = loadedStore.store || { version: 1, principals: [], sessions: [] };
  const isEmpty = store.principals.length === 0;

  // 3 & 4. Uninitialized store
  // NOTE (R03): this loopback allowance is a bootstrap *signal* only — it
  // lets the UI discover that the store is empty. Creating the first owner
  // is gated separately by the one-time bootstrap token in POST
  // /api/authz/init (see getBootstrapToken/verifyBootstrapToken); decide()
  // itself cannot check that proof because it never sees the presented
  // token. The allowance ends the moment the store is non-empty.
  if (isEmpty) {
    if (reqContext.source === 'loopback' || opts.isLoopback) {
      return { allowed: true, reason: 'allow_local_board' };
    }
    return { allowed: false, reason: 'deny_unauthenticated' };
  }

  // 5. Unauthenticated / unknown
  if (!principal) {
    return { allowed: false, reason: 'deny_unauthenticated' };
  }
  if (!store.principals.some(p => p.id === principal.id)) {
    return { allowed: false, reason: 'deny_unknown_principal' };
  }

  // 6. Disabled
  if (principal.disabled) {
    return { allowed: false, reason: 'deny_disabled_principal', principalId: principal.id };
  }

  // 7. Explicit revocations
  if (Array.isArray(principal.revocations) && principal.revocations.includes(permission)) {
    return { allowed: false, reason: 'deny_revoked', principalId: principal.id };
  }

  // 8. Owner role
  if (principal.role === 'owner') {
    return { allowed: true, reason: 'allow_owner', principalId: principal.id };
  }

  // 8b. Scoped grants govern this permission (R09): if the principal holds
  // any explicit grant for this permission with a non-empty scope, the scope
  // decides — role defaults must not rescue a resource outside the grant.
  // Previously step 9 returned allow_role_default before scopes were ever
  // consulted, so a scoped grant provided no isolation at all.
  if (Array.isArray(principal.grants)) {
    const scopedGrants = principal.grants.filter(
      g => g.permission === permission && g.scope && Object.keys(g.scope).length > 0
    );
    if (scopedGrants.length > 0) {
      if (!target || Object.keys(target).length === 0) {
        return { allowed: false, reason: 'deny_scope', principalId: principal.id };
      }
      for (const grant of scopedGrants) {
        if (!matchesGrantContext(grant.context, reqContext)) {
          return { allowed: false, reason: 'deny_context', principalId: principal.id };
        }
        let scopeMatches = true;
        for (const [k, v] of Object.entries(grant.scope)) {
          if (target[k] !== v) {
            scopeMatches = false;
            break;
          }
        }
        if (scopeMatches) {
          return { allowed: true, reason: 'allow_explicit_grant', principalId: principal.id };
        }
      }
      return { allowed: false, reason: 'deny_scope', principalId: principal.id };
    }
  }

  // Check CASL subject and action
  const subject = PERMISSION_SUBJECT[permission];
  const [, action] = permission.split(':');
  if (!subject || !action) {
    return { allowed: false, reason: 'deny_missing_grant', principalId: principal.id };
  }

  // 9. Role default permissions
  const defaults = ROLE_PERMISSIONS[principal.role] || [];
  if (defaults.includes(permission)) {
    return { allowed: true, reason: 'allow_role_default', principalId: principal.id };
  }

  // 10. Explicit grants
  if (Array.isArray(principal.grants)) {
    const matchingGrants = principal.grants.filter(g => g.permission === permission);
    for (const grant of matchingGrants) {
      if (!matchesGrantContext(grant.context, reqContext)) {
        return { allowed: false, reason: 'deny_context', principalId: principal.id };
      }

      if (grant.scope && Object.keys(grant.scope).length > 0) {
        let scopeMatches = true;
        for (const [k, v] of Object.entries(grant.scope)) {
          // Strict: a target that does not carry the scoped key cannot
          // match it. (Previously `target[k] !== undefined &&` made a
          // missing key count as a match — vacuous scoping.)
          if (target[k] !== v) {
            scopeMatches = false;
            break;
          }
        }
        if (scopeMatches) {
          return { allowed: true, reason: 'allow_explicit_grant', principalId: principal.id };
        }
      } else {
        return { allowed: true, reason: 'allow_explicit_grant', principalId: principal.id };
      }
    }
  }

  return { allowed: false, reason: 'deny_missing_grant', principalId: principal.id };
}
