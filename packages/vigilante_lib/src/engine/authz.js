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
  // M3 fix: webhook must not reach active scanning (scans:run);
  // grant explicitly+scoped if a webhook truly needs it.
  webhook: ['simulations:run']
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
// NEW-1: a session chain may be renewed without re-authentication only
// within an absolute window from the original credential proof, and only
// a bounded number of times. After that, fresh credentials are required.
export const SESSION_ABSOLUTE_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
export const MAX_SESSION_RENEWALS = 2;
export const MAX_SESSIONS_PER_PRINCIPAL = 10;
export const MIN_PASSWORD_LENGTH = 12;
// AB-8/AB-20: operator-chosen bootstrap / break-glass tokens must not be
// short guessable strings.
export const MIN_BOOTSTRAP_TOKEN_LENGTH = 16;
export const BOOTSTRAP_TOKEN_TTL_MS = 15 * 60 * 1000;
export const BOOTSTRAP_TOKEN_MAX_ATTEMPTS = 5;
export const BOOTSTRAP_TOKEN_LOCKOUT_MS = 15 * 60 * 1000;
// AB-4: the ONLY permission an empty-store loopback caller may be allowed.
// It is a bootstrap/status signal, not a real capability; it is deliberately
// absent from PERMISSIONS so it can never be granted to a principal.
export const BOOTSTRAP_STATUS_PERMISSION = 'authz:bootstrap_status';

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
  // AB-7: only principals an owner explicitly marks ldapManagedRole have
  // their role overwritten by LDAP group mapping at login. Everyone else
  // keeps the locally assigned role (auto-provisioned users start viewer).
  ldapManagedRole: z.boolean().optional(),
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
  expiresAt: z.string().datetime(),
  // NEW-1: when credentials were last actually presented, and how many
  // times this chain has been renewed since. Optional for pre-existing
  // sessions; readers fall back to createdAt / 0.
  authAt: z.string().datetime().optional(),
  renewals: z.number().int().min(0).optional()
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
  // AB-22: hash both sides to a fixed length first so neither length nor
  // content position leaks through comparison timing.
  const bufA = crypto.createHash('sha256').update(a).digest();
  const bufB = crypto.createHash('sha256').update(b).digest();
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
let bootstrapTokenExpiresAt = 0;
let bootstrapTokenFailedAttempts = 0;
let bootstrapTokenLockedUntil = 0;
let warnedShortBootstrapEnvToken = false;

function bootstrapTokenTtlMs() {
  const raw = Number(process.env.VIGILANTE_BOOTSTRAP_TOKEN_TTL_MS);
  if (Number.isFinite(raw) && raw > 0) {
    return Math.min(24 * 60 * 60 * 1000, Math.max(60 * 1000, Math.floor(raw)));
  }
  return BOOTSTRAP_TOKEN_TTL_MS;
}

export function getBootstrapToken() {
  const envToken = process.env.VIGILANTE_BOOTSTRAP_TOKEN;
  if (envToken && envToken.trim()) {
    const trimmed = envToken.trim();
    if (trimmed.length < MIN_BOOTSTRAP_TOKEN_LENGTH) {
      // AB-8: a short operator token is guessable; refuse it outright
      // rather than honoring a weak bootstrap secret.
      if (!warnedShortBootstrapEnvToken) {
        warnedShortBootstrapEnvToken = true;
        console.warn(
          `[authz] SECURITY: VIGILANTE_BOOTSTRAP_TOKEN is shorter than ${MIN_BOOTSTRAP_TOKEN_LENGTH} characters and will be REFUSED. ` +
            'Set a longer random value or unset it to use the minted token.'
        );
      }
      return { token: null, generated: false };
    }
    return { token: trimmed, generated: false };
  }
  const now = Date.now();
  if (now < bootstrapTokenLockedUntil) {
    // Attempt cap tripped: mint nothing new until the lockout passes.
    return { token: null, generated: true, locked: true };
  }
  if (!bootstrapToken || now >= bootstrapTokenExpiresAt) {
    bootstrapToken = crypto.randomBytes(32).toString('base64url');
    bootstrapTokenExpiresAt = now + bootstrapTokenTtlMs();
    bootstrapTokenFailedAttempts = 0;
    bootstrapTokenLogged = true;
    console.warn(
      '[authz] BOOTSTRAP TOKEN (single-use, authz store is empty, expires in ' +
        `${Math.round(bootstrapTokenTtlMs() / 60000)} minutes): ` +
        bootstrapToken +
        ' — present it as bootstrapToken to POST /api/authz/init from the local board. ' +
        'It expires once the first owner is created; do not share it.'
    );
  }
  return { token: bootstrapToken, generated: true, expiresAt: bootstrapTokenExpiresAt };
}

export function verifyBootstrapToken(candidate) {
  if (!candidate || typeof candidate !== 'string') return false;
  const now = Date.now();
  if (now < bootstrapTokenLockedUntil) return false;
  const { token, generated } = getBootstrapToken();
  if (!token) return false;
  if (timingSafeEqualString(candidate, token)) {
    bootstrapTokenFailedAttempts = 0;
    return true;
  }
  // AB-8: cap online guessing. Only the minted token can be invalidated;
  // an env token stays configured, but verification still locks out.
  bootstrapTokenFailedAttempts += 1;
  if (bootstrapTokenFailedAttempts >= BOOTSTRAP_TOKEN_MAX_ATTEMPTS) {
    bootstrapTokenFailedAttempts = 0;
    bootstrapTokenLockedUntil = now + BOOTSTRAP_TOKEN_LOCKOUT_MS;
    if (generated) {
      bootstrapToken = null;
      bootstrapTokenExpiresAt = 0;
      bootstrapTokenLogged = false;
    }
    console.warn(
      '[authz] SECURITY: bootstrap token verification locked out after ' +
        `${BOOTSTRAP_TOKEN_MAX_ATTEMPTS} failed attempts; retry after the lockout.`
    );
  }
  return false;
}

/**
 * Clear the minted bootstrap token (after a successful init). An
 * operator-configured VIGILANTE_BOOTSTRAP_TOKEN is configuration, not a
 * minted secret, so there is nothing to clear for it. AB-8: reset the
 * logged flag too, so a later empty-store window mints AND logs a fresh
 * token instead of silently minting one nobody can read.
 */
export function consumeBootstrapToken() {
  bootstrapToken = null;
  bootstrapTokenLogged = false;
  bootstrapTokenExpiresAt = 0;
  bootstrapTokenFailedAttempts = 0;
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

  // AB-20: never materialize into an empty store. Doing so made the store
  // non-empty, which refused initOwner and ended the bootstrap window —
  // first use of the break-glass token pre-empted owner creation. The
  // operator must initialize a real owner first.
  if (store.principals.length === 0) {
    throw new AuthzInvariantError(
      'Refusing to materialize bootstrap-owner into an empty authz store; initialize the first owner first.'
    );
  }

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
      return timingSafeEqualString(hashToken(secret), tokenHash);
    }
    if (tokenHash.startsWith('scrypt:')) {
      const parts = tokenHash.split(':');
      if (parts.length !== 3) return false;
      const [, salt, expectedHashHex] = parts;
      const derived = crypto.scryptSync(secret, salt, 64);
      return timingSafeEqualString(derived.toString('hex'), expectedHashHex);
    }
  } catch {
    return false;
  }
  return false;
}

/**
 * Async variant (AB-10): scrypt runs on the libuv threadpool instead of
 * blocking the event loop. Use on request paths.
 */
export async function verifyPasswordOrTokenAsync(secret, tokenHash) {
  if (!secret || !tokenHash || typeof secret !== 'string' || typeof tokenHash !== 'string') {
    return false;
  }
  try {
    if (tokenHash.startsWith('sha256:')) {
      return timingSafeEqualString(hashToken(secret), tokenHash);
    }
    if (tokenHash.startsWith('scrypt:')) {
      const parts = tokenHash.split(':');
      if (parts.length !== 3) return false;
      const [, salt, expectedHashHex] = parts;
      const derived = await new Promise((resolve, reject) => {
        crypto.scrypt(secret, salt, 64, (err, key) => (err ? reject(err) : resolve(key)));
      });
      return timingSafeEqualString(derived.toString('hex'), expectedHashHex);
    }
  } catch {
    return false;
  }
  return false;
}

/**
 * Resolve principal by API TOKEN only (AB-10).
 *
 * Previously any presented secret that missed the sha256 pass ran
 * synchronous scrypt against every scrypt-hashed principal, so bogus
 * Authorization headers were an unauthenticated CPU/event-loop DoS that
 * scaled with principal count. Passwords are now verified only for a
 * NAMED principal on the login path (resolvePrincipalByNameAndPassword),
 * asynchronously. A password presented as a bearer token no longer
 * resolves — that is a deliberate breaking change.
 */
export function resolvePrincipalByToken(store, rawSecret) {
  if (!rawSecret || !store || !Array.isArray(store.principals)) {
    return null;
  }
  const computed = hashToken(rawSecret);
  // AB-22: compare against every candidate without early exit so the
  // matching principal's position is not a timing oracle.
  let match = null;
  for (const p of store.principals) {
    if (!p.tokenHash || !p.tokenHash.startsWith('sha256:')) continue;
    if (timingSafeEqualString(computed, p.tokenHash)) match = p;
  }
  return match;
}

/**
 * Login-path password verification for a named principal (AB-10).
 * Matches by principal name or ldapUid (case-insensitive), runs at most
 * one async scrypt, and returns null for unknown names, token-hashed
 * principals, and wrong passwords alike.
 */
export async function resolvePrincipalByNameAndPassword(store, name, password) {
  if (!store || !Array.isArray(store.principals) || !name || !password) return null;
  const target = String(name).trim().toLowerCase();
  if (!target) return null;
  const principal =
    store.principals.find(
      p =>
        p.name.toLowerCase() === target ||
        (p.ldapUid && String(p.ldapUid).trim().toLowerCase() === target)
    ) || null;
  if (!principal || !principal.tokenHash || !principal.tokenHash.startsWith('scrypt:')) {
    return null;
  }
  const ok = await verifyPasswordOrTokenAsync(password, principal.tokenHash);
  return ok ? principal : null;
}

/**
 * In-memory cache for authz.yaml (AB-6).
 *
 * Two defects fixed here:
 * 1. Mutate-before-save phantom state: loadAuthzStore used to return the
 *    cached object itself, so a mutator that edited it and then failed
 *    validation/write still took effect in-process (including a role
 *    escalation the API reported as an error). Loads now return a deep
 *    clone; the cache is swapped only after a successful save.
 * 2. Stale revocations: the cache was keyed on mtime+size only, so an
 *    external edit preserving both served stale grants indefinitely.
 *    The key is now a content hash (the file is small; reading it per
 *    load is cheap) plus inode/mtime/size.
 */
let cachedStore = null;
let cachedMtimeMs = 0;
let cachedSize = 0;
let cachedIno = 0;
let cachedContentHash = '';
let cachedFilePath = '';
let warnedAuthzDisabled = false;

export function invalidateAuthzCache() {
  cachedStore = null;
  cachedMtimeMs = 0;
  cachedSize = 0;
  cachedIno = 0;
  cachedContentHash = '';
  cachedFilePath = '';
}

function cloneStore(store) {
  return structuredClone(store);
}

/**
 * Load authz store from file.
 * Returns { state: 'disabled' | 'invalid' | 'ready', store?, error? }
 * The returned store is a clone: mutating it never affects the cache or
 * other callers until saveAuthzStore succeeds.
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
    const raw = fsSync.readFileSync(filePath, 'utf8');
    const contentHash = crypto.createHash('sha256').update(raw).digest('hex');
    if (
      !forceReload &&
      cachedStore &&
      cachedFilePath === filePath &&
      cachedContentHash === contentHash &&
      cachedIno === stats.ino &&
      cachedMtimeMs === stats.mtimeMs &&
      cachedSize === stats.size
    ) {
      return { state: 'ready', store: cloneStore(cachedStore) };
    }

    const parsed = yamlLoad(raw);
    const validated = AuthzStoreSchema.parse(parsed || { version: 1, principals: [], sessions: [] });

    // Prune expired sessions in memory
    const now = Date.now();
    validated.sessions = validated.sessions.filter(s => new Date(s.expiresAt).getTime() > now);

    cachedStore = validated;
    cachedMtimeMs = stats.mtimeMs;
    cachedSize = stats.size;
    cachedIno = stats.ino;
    cachedContentHash = contentHash;
    cachedFilePath = filePath;

    return { state: 'ready', store: cloneStore(validated) };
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
  // AB-6: swap the cache only after the write succeeded, and record the
  // full key (size was previously left stale).
  cachedStore = cloneStore(validated);
  cachedMtimeMs = stats.mtimeMs;
  cachedSize = stats.size;
  cachedIno = stats.ino;
  cachedContentHash = crypto.createHash('sha256').update(yamlStr).digest('hex');
  cachedFilePath = filePath;
}

/**
 * Ensure at least one active owner remains
 */
export function assertNotLastOwner(store, targetPrincipalId, actionDescription) {
  // AB-20: the env-token bootstrap-owner never counts as the owner who
  // keeps the store administrable — otherwise the real owner could be
  // disabled/deleted leaving only the break-glass token.
  const activeOwners = (store.principals || []).filter(
    p => p.role === 'owner' && !p.disabled && p.id !== BOOTSTRAP_OWNER_ID
  );
  if (activeOwners.length === 1 && activeOwners[0].id === targetPrincipalId) {
    throw new AuthzInvariantError(
      `Cannot ${actionDescription}: principal '${targetPrincipalId}' is the last active owner.`
    );
  }
}

/**
 * Create a new browser session for a principal
 */
export async function createSession(principalId, filePath = getVigilanteAuthzFile(), opts = {}) {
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
  // NEW-1: renewals carry the original authAt forward; the absolute cap
  // bounds the whole chain no matter how often it is renewed.
  const authAt = opts.authAt ? new Date(opts.authAt) : now;
  const renewals = Number.isInteger(opts.renewals) && opts.renewals > 0 ? opts.renewals : 0;
  const absoluteExpiry = authAt.getTime() + SESSION_ABSOLUTE_TTL_MS;
  if (absoluteExpiry <= now.getTime()) {
    throw new AuthzInvariantError('Session absolute lifetime exceeded; re-authentication required.');
  }
  const expiresAt = new Date(Math.min(now.getTime() + SESSION_TTL_MS, absoluteExpiry));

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
    expiresAt: expiresAt.toISOString(),
    authAt: authAt.toISOString(),
    renewals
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

  // AB-22: constant-time compare against every session, no early exit.
  let session = null;
  for (const candidate of store.sessions) {
    if (timingSafeEqualString(candidate.idHash, idHash)) session = candidate;
  }
  if (!session) {
    return { principal: null, expired: false };
  }

  const sessionInfo = {
    createdAt: session.createdAt,
    expiresAt: session.expiresAt,
    authAt: session.authAt || session.createdAt,
    renewals: Number.isInteger(session.renewals) ? session.renewals : 0
  };
  if (new Date(session.expiresAt).getTime() <= now) {
    return { principal: null, expired: true, principalId: session.principalId, session: sessionInfo };
  }

  // NOTE (NEW-2): a disabled principal is still returned here so decide()
  // can deny with deny_disabled_principal; identity surfaces (me route)
  // must not serve it. createSession refuses disabled principals.
  const p = store.principals.find(x => x.id === session.principalId);
  return { principal: p || null, expired: false, session: sessionInfo };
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
    ldapManagedRole: p.ldapManagedRole === true,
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
 * Synchronize an authenticated OpenLDAP user into authz.yaml (AB-7).
 * Matches only an explicit ldapUid link; never adopts by name. New users
 * are provisioned only when autoProvision is explicitly enabled, as
 * viewer. Role sync from group mapping requires ldapManagedRole.
 */
export async function syncLdapPrincipal(
  authResult,
  { autoProvision = false } = {},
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

  // AB-7: match ONLY on an explicit ldapUid link set by an owner. The old
  // adopt-by-display-name fallback merged a directory account into a
  // same-named local principal (preserving its password/token) and
  // overwrote its role — an identity-collision escalation.
  const existing = findPrincipalByLdapUid(store, uid);

  if (existing) {
    if (existing.disabled) {
      throw new Error(`Principal '${existing.name}' is disabled.`);
    }

    // AB-7: group-mapped role overwrites the local role only when an
    // owner explicitly marked this principal ldapManagedRole.
    let nextRole = existing.role;
    if (existing.ldapManagedRole === true) {
      nextRole = mappedRole;
      // Protect last active owner from demotion
      if (existing.role === 'owner' && mappedRole !== 'owner') {
        const activeOwners = store.principals.filter(
          p => p.role === 'owner' && !p.disabled && p.id !== BOOTSTRAP_OWNER_ID
        );
        if (activeOwners.length <= 1) {
          nextRole = 'owner';
        }
      }
    }

    const roleChanged = nextRole !== existing.role;
    existing.ldapGroups = groups;
    existing.role = nextRole;
    existing.updatedAt = now;
    if (roleChanged) {
      // AB-9: sessions minted under the old role must not survive it.
      store.sessions = store.sessions.filter(sess => sess.principalId !== existing.id);
    }

    await saveAuthzStore(store, filePath);
    return existing;
  }

  // AB-7: auto-provisioning is opt-in (caller passes the operator's
  // ldapCfg.autoProvisionPrincipals), and a provisioned principal starts
  // as viewer with a locally managed role — group mapping alone never
  // grants privilege. An owner promotes / links explicitly afterwards.
  if (!autoProvision) {
    return null;
  }

  const id = `user_${crypto.randomBytes(6).toString('hex')}`;
  const newPrincipal = {
    id,
    name: authResult.displayName || uid,
    kind: 'human',
    role: 'viewer',
    ldapUid: uid,
    ldapGroups: groups,
    ldapManagedRole: false,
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
  // AB-20: a store holding only the legacy materialized bootstrap-owner
  // is still uninitialized — init must not be locked out by it.
  const realPrincipals = store.principals.filter(p => p.id !== BOOTSTRAP_OWNER_ID);
  if (realPrincipals.length > 0) {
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
    // AB-8: custom owner tokens get a floor like passwords do.
    if (token.trim().length < MIN_BOOTSTRAP_TOKEN_LENGTH) {
      throw new Error(`Custom token must be at least ${MIN_BOOTSTRAP_TOKEN_LENGTH} characters`);
    }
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

  store.principals = [...store.principals.filter(p => p.id === BOOTSTRAP_OWNER_ID), owner];
  await saveAuthzStore(store, filePath);

  return {
    principal: toPublicPrincipal(owner),
    secret: secretToReturn,
    isCustomPassword
  };
}

/**
 * AB-21/AB-7: identity links must be unique. Duplicate oidcSubject or
 * ldapUid values let one external identity resolve to whichever matching
 * principal comes first — possibly the more privileged one.
 */
function assertIdentityLinksUnique(store, { oidcSubject, ldapUid }, excludeId = null) {
  if (oidcSubject) {
    const clash = store.principals.find(p => p.id !== excludeId && p.oidcSubject === oidcSubject);
    if (clash) {
      throw new AuthzInvariantError(`oidcSubject is already linked to principal '${clash.id}'.`);
    }
  }
  if (ldapUid) {
    const target = String(ldapUid).trim().toLowerCase();
    const clash = store.principals.find(
      p => p.id !== excludeId && p.ldapUid && String(p.ldapUid).trim().toLowerCase() === target
    );
    if (clash) {
      throw new AuthzInvariantError(`ldapUid is already linked to principal '${clash.id}'.`);
    }
  }
}

/**
 * Add a new principal
 */
export async function addPrincipal(
  { name, kind = 'human', role = 'viewer', oidcSubject = undefined, ldapUid = undefined, ldapGroups = undefined, ldapManagedRole = undefined, grants = [], revocations = [] },
  filePath = getVigilanteAuthzFile()
) {
  const loaded = loadAuthzStore(filePath);
  if (loaded.state !== 'ready' || !loaded.store) throw new Error('Authz store not ready');
  const store = loaded.store;
  assertIdentityLinksUnique(store, { oidcSubject, ldapUid });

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
    ldapManagedRole: ldapManagedRole === true ? true : undefined,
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
  assertIdentityLinksUnique(
    store,
    {
      oidcSubject: patch.oidcSubject !== undefined ? patch.oidcSubject || undefined : undefined,
      ldapUid: patch.ldapUid !== undefined ? patch.ldapUid || undefined : undefined
    },
    id
  );

  // AB-9: capture identity/privilege changes before applying the patch;
  // sessions minted under the old state must not survive them (a disabled
  // principal's sessions previously resurrected on re-enable).
  const revokeSessions =
    (patch.disabled === true && !p.disabled) ||
    (patch.role !== undefined && patch.role !== p.role) ||
    (patch.oidcSubject !== undefined && (patch.oidcSubject || undefined) !== p.oidcSubject) ||
    (patch.ldapUid !== undefined &&
      (patch.ldapUid ? String(patch.ldapUid).trim() : undefined) !== p.ldapUid);

  if (patch.name !== undefined) p.name = patch.name;
  if (patch.role !== undefined) p.role = patch.role;
  if (patch.disabled !== undefined) p.disabled = patch.disabled;
  if (patch.oidcSubject !== undefined) p.oidcSubject = patch.oidcSubject || undefined;
  if (patch.ldapUid !== undefined) p.ldapUid = patch.ldapUid ? String(patch.ldapUid).trim() : undefined;
  if (patch.ldapGroups !== undefined) p.ldapGroups = Array.isArray(patch.ldapGroups) ? patch.ldapGroups : undefined;
  if (patch.ldapManagedRole !== undefined) p.ldapManagedRole = patch.ldapManagedRole === true;
  if (patch.grants !== undefined) p.grants = patch.grants;
  if (patch.revocations !== undefined) p.revocations = patch.revocations;
  p.updatedAt = new Date().toISOString();

  if (revokeSessions) {
    store.sessions = store.sessions.filter(sess => sess.principalId !== id);
  }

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
 * Build CASL MongoAbility for principal rules.
 *
 * AB-11: this must not diverge from decide(). Owner no longer gets a
 * blanket `manage all` layered under revocations (CASL rule precedence
 * made revoked permissions reappear); owner permissions are enumerated
 * minus revocations. Grants carrying a context (time window / source /
 * auth method) cannot be expressed in CASL, so they are OMITTED rather
 * than shown unconditional — the ability may understate, never overstate,
 * what decide() would allow. decide() remains authoritative for gating.
 */
export function buildAbilityFor(principal) {
  const { can, cannot, build } = new AbilityBuilder(createMongoAbility);

  if (!principal || principal.disabled) {
    return build();
  }

  const revocations = new Set(Array.isArray(principal.revocations) ? principal.revocations : []);
  const defaults = ROLE_PERMISSIONS[principal.role] || [];
  for (const perm of defaults) {
    if (revocations.has(perm)) continue;
    const subject = PERMISSION_SUBJECT[perm];
    const [, action] = perm.split(':');
    if (subject && action) {
      can(action, subject);
    }
  }

  // Explicit grants (context-bearing grants omitted, see above)
  if (Array.isArray(principal.grants)) {
    for (const grant of principal.grants) {
      if (revocations.has(grant.permission)) continue;
      if (grant.context && Object.keys(grant.context).length > 0) continue;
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
  for (const rev of revocations) {
    const subject = PERMISSION_SUBJECT[rev];
    const [, action] = rev.split(':');
    if (subject && action) {
      cannot(action, subject);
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
 * 3. Store uninitialized (no real principals) & loopback caller asking
 *    for BOOTSTRAP_STATUS_PERMISSION -> allow_local_board; every other
 *    permission -> deny_bootstrap_only (AB-4). An authenticated
 *    bootstrap-owner in a legacy only-bootstrap store still evaluates
 *    normally below.
 * 4. Unauthenticated / unknown principal -> deny_unauthenticated / deny_unknown_principal
 * 5. Disabled principal -> deny_disabled_principal
 * 6. Explicit revocation -> deny_revoked
 * 7. Owner role -> allow_owner
 * 7b. Scoped grants govern -> if the principal holds any explicit grant
 *     for this permission with a non-empty scope, role defaults do NOT
 *     apply: an unscoped grant for the same permission still allows
 *     (it is explicitly broader), otherwise the scope decides
 *     (allow_explicit_grant / deny_scope / deny_context). A missing or
 *     empty target denies (deny_scope).
 * 8. Role default permissions -> allow_role_default
 * 9. Explicit grant (unscoped) -> allow_explicit_grant (or deny_context)
 * 10. Fallback -> deny_missing_grant
 *
 * AB-5: the principal is re-loaded from the store by id; caller-supplied
 * role/grants/disabled/revocations are ignored.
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
  const realPrincipals = store.principals.filter(p => p.id !== BOOTSTRAP_OWNER_ID);
  const isUninitialized = realPrincipals.length === 0;
  const storedPrincipal = principal
    ? store.principals.find(p => p.id === principal.id) || null
    : null;

  // 3. Uninitialized store (AB-4): loopback may learn that bootstrap is
  // needed, nothing more. Creating the first owner is gated separately
  // by the bootstrap token in POST /api/authz/init.
  if (isUninitialized && !storedPrincipal) {
    const isLoopback = reqContext.source === 'loopback' || opts.isLoopback;
    if (isLoopback && permission === BOOTSTRAP_STATUS_PERMISSION) {
      return { allowed: true, reason: 'allow_local_board' };
    }
    if (isLoopback) {
      return { allowed: false, reason: 'deny_bootstrap_only' };
    }
    return { allowed: false, reason: 'deny_unauthenticated' };
  }

  // 4. Unauthenticated / unknown. AB-5: evaluate the STORE record.
  if (!principal) {
    return { allowed: false, reason: 'deny_unauthenticated' };
  }
  if (!storedPrincipal) {
    return { allowed: false, reason: 'deny_unknown_principal' };
  }
  principal = storedPrincipal;

  // Unknown permissions deny for everyone, owner included.
  if (!PERMISSIONS.includes(permission)) {
    return { allowed: false, reason: 'deny_missing_grant', principalId: principal.id };
  }

  // 5. Disabled
  if (principal.disabled) {
    return { allowed: false, reason: 'deny_disabled_principal', principalId: principal.id };
  }

  // 6. Explicit revocations
  if (Array.isArray(principal.revocations) && principal.revocations.includes(permission)) {
    return { allowed: false, reason: 'deny_revoked', principalId: principal.id };
  }

  // 7. Owner role
  if (principal.role === 'owner') {
    return { allowed: true, reason: 'allow_owner', principalId: principal.id };
  }

  const grantsForPermission = Array.isArray(principal.grants)
    ? principal.grants.filter(g => g.permission === permission)
    : [];
  const scopedGrants = grantsForPermission.filter(
    g => g.scope && Object.keys(g.scope).length > 0
  );
  const unscopedGrants = grantsForPermission.filter(
    g => !g.scope || Object.keys(g.scope).length === 0
  );

  // 7b. Scoped grants govern this permission (R09): role defaults must
  // not rescue a resource outside the grant. AB-11: evaluate ALL grants
  // — a context/scope mismatch on one must not mask a later match, and
  // an explicitly unscoped grant for the same permission still allows.
  if (scopedGrants.length > 0) {
    let sawContextDeny = false;
    for (const grant of unscopedGrants) {
      if (matchesGrantContext(grant.context, reqContext)) {
        return { allowed: true, reason: 'allow_explicit_grant', principalId: principal.id };
      }
      sawContextDeny = true;
    }
    if (target && Object.keys(target).length > 0) {
      for (const grant of scopedGrants) {
        const scopeMatches = Object.entries(grant.scope).every(([k, v]) => target[k] === v);
        if (!scopeMatches) continue;
        if (matchesGrantContext(grant.context, reqContext)) {
          return { allowed: true, reason: 'allow_explicit_grant', principalId: principal.id };
        }
        sawContextDeny = true;
      }
    }
    return {
      allowed: false,
      reason: sawContextDeny ? 'deny_context' : 'deny_scope',
      principalId: principal.id
    };
  }

  // Check CASL subject and action
  const subject = PERMISSION_SUBJECT[permission];
  const [, action] = permission.split(':');
  if (!subject || !action) {
    return { allowed: false, reason: 'deny_missing_grant', principalId: principal.id };
  }

  // 8. Role default permissions
  const defaults = ROLE_PERMISSIONS[principal.role] || [];
  if (defaults.includes(permission)) {
    return { allowed: true, reason: 'allow_role_default', principalId: principal.id };
  }

  // 9. Explicit grants (AB-11: try every grant before denying)
  let sawContextDeny = false;
  for (const grant of grantsForPermission) {
    if (!matchesGrantContext(grant.context, reqContext)) {
      sawContextDeny = true;
      continue;
    }
    if (grant.scope && Object.keys(grant.scope).length > 0) {
      // Strict: a target that does not carry the scoped key cannot match.
      const scopeMatches =
        target && Object.entries(grant.scope).every(([k, v]) => target[k] === v);
      if (scopeMatches) {
        return { allowed: true, reason: 'allow_explicit_grant', principalId: principal.id };
      }
    } else {
      return { allowed: true, reason: 'allow_explicit_grant', principalId: principal.id };
    }
  }
  if (sawContextDeny) {
    return { allowed: false, reason: 'deny_context', principalId: principal.id };
  }

  return { allowed: false, reason: 'deny_missing_grant', principalId: principal.id };
}
