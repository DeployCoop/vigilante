import { NextResponse } from 'next/server';
import {
  loadAuthzStore,
  resolvePrincipalByToken,
  createSession,
  revokeSession,
  syncLdapPrincipal,
  ensureBootstrapOwnerPrincipal
} from 'vigilante_lib/engine/authz.js';
import {
  resolveVigilanteLdapConfig,
  authenticateLdapUser
} from 'vigilante_lib/engine/authz-ldap.js';
import {
  SESSION_COOKIE_NAME,
  extractSessionId,
  recordAuthEvent,
  resolveAuthzContext,
  sessionCookieOptions,
  timingSafeEqual
} from '@/lib/authz';
import { apiError } from '@/lib/route-error';

export const dynamic = 'force-dynamic';

/**
 * Login rate limit (R24). In-memory, per client IP, failed attempts only.
 * Best-effort: per process, resets on restart. Successful logins clear the
 * counter; the check runs before any credential work, so a flood cannot burn
 * CPU on scrypt even with many principals in the store. Already-authenticated
 * callers (valid session/token) bypass it — they have already proved identity.
 */
const LOGIN_RATE_LIMIT_MAX = 10;
const LOGIN_RATE_LIMIT_WINDOW_MS = 10 * 60 * 1000;
const loginAttempts = new Map<string, { count: number; resetAt: number }>();

function loginClientId(req: Request): string {
  const forwarded = req.headers.get('x-forwarded-for');
  if (forwarded) {
    const first = forwarded.split(',')[0]?.trim();
    if (first) return `ip:${first}`;
  }
  return 'ip:direct';
}

function loginAttemptsRemaining(req: Request): number {
  const id = loginClientId(req);
  const entry = loginAttempts.get(id);
  if (!entry) return LOGIN_RATE_LIMIT_MAX;
  if (Date.now() >= entry.resetAt) {
    loginAttempts.delete(id);
    return LOGIN_RATE_LIMIT_MAX;
  }
  return Math.max(0, LOGIN_RATE_LIMIT_MAX - entry.count);
}

function recordFailedLogin(req: Request): void {
  const id = loginClientId(req);
  const now = Date.now();
  const entry = loginAttempts.get(id);
  if (!entry || now >= entry.resetAt) {
    loginAttempts.set(id, { count: 1, resetAt: now + LOGIN_RATE_LIMIT_WINDOW_MS });
  } else {
    entry.count += 1;
  }
}

function clearFailedLogins(req: Request): void {
  loginAttempts.delete(loginClientId(req));
}

/**
 * OpenLDAP { username, password } or Token/Password -> session exchange
 */
export async function POST(req: Request) {
  const loaded = loadAuthzStore();
  if (loaded.state !== 'ready' || !loaded.store) {
    return apiError(409, 'Authorization is not initialized yet.', { reason: 'authz_not_enabled' });
  }
  const store = loaded.store;
  const ldapCfg = resolveVigilanteLdapConfig();

  const ctx = await resolveAuthzContext(req);
  let who = ctx.principal && !ctx.principal.disabled ? ctx.principal : null;
  let eventType = 'session_created';

  if (!who) {
    if (loginAttemptsRemaining(req) <= 0) {
      return apiError(429, 'Too many failed login attempts. Try again later.', {
        reason: 'rate_limited'
      });
    }
    const body = await req.json().catch(() => ({}));
    const username =
      typeof body?.username === 'string' && body.username.trim()
        ? body.username.trim()
        : null;
    const password =
      typeof body?.password === 'string' && body.password.trim()
        ? body.password.trim()
        : null;

    // 1. OpenLDAP { username, password } flow
    if (username && password && (ldapCfg.enabled || body?.authMethod === 'ldap')) {
      const ldapRes = await authenticateLdapUser(username, password);
      if (ldapRes.ok) {
        try {
          const synced = await syncLdapPrincipal(ldapRes, {
            autoProvision: ldapCfg.autoProvisionPrincipals
          });
          if (!synced) {
            recordFailedLogin(req);
            return apiError(403, 'OpenLDAP user is not provisioned in Vigilante.', {
              reason: 'deny_unknown_principal'
            });
          }
          who = synced;
          eventType = 'ldap_session_created';
        } catch (err: unknown) {
          // R58: syncLdapPrincipal's raw error text must not reach the
          // caller — the 403 carries only the generic wording; the
          // original error is logged server-side.
          console.error('[authz/session] syncLdapPrincipal failed:', err);
          recordFailedLogin(req);
          return apiError(403, 'Principal is disabled', { reason: 'deny_disabled_principal' });
        }
      } else if (
        ldapCfg.allowLocalBreakGlass &&
        (ldapRes.code === 'USER_NOT_FOUND' || ldapRes.code === 'LDAP_UNAVAILABLE')
      ) {
        // Fall through to the local token / break-glass flow below.
      } else {
        // Every other LDAP failure gets the same generic 401. The old
        // code returned the directory error verbatim — "User 'alice' was
        // not found in OpenLDAP directory" — which let anyone enumerate
        // directory users, and the ACCOUNT_LOCKED 403 leaked lock state
        // (and therefore existence) for any guessed username, no
        // password required. The detailed code stays server-side only.
        recordFailedLogin(req);
        return apiError(401, 'Invalid username or password', {
          reason: 'deny_unauthenticated'
        });
      }
    }

    // 2. Local token or break-glass password flow
    if (!who) {
      if (store.principals.length === 0) {
        return apiError(409, 'Authorization is not initialized yet.', { reason: 'authz_not_enabled' });
      }

      const secret =
        typeof body?.token === 'string' && body.token.trim()
          ? body.token.trim()
          : password;

      if (secret) {
        const principal = resolvePrincipalByToken(store, secret);
        if (principal) {
          if (principal.disabled) {
            recordFailedLogin(req);
            return apiError(403, 'Principal is disabled', { reason: 'deny_disabled_principal' });
          }
          if (!username || principal.name.toLowerCase() === username.toLowerCase()) {
            who = principal;
          }
        } else if (
          process.env.VIGILANTE_API_TOKEN &&
          timingSafeEqual(secret, process.env.VIGILANTE_API_TOKEN)
        ) {
          // R26: the bootstrap owner must exist in the store for
          // createSession() to accept it (the old code set the synthetic
          // principal and createSession threw "Principal not found" → 500).
          // Materialize it on first bootstrap-token use; no-op once present.
          who = await ensureBootstrapOwnerPrincipal();
        }
      }
    }
  }

  if (!who) {
    recordFailedLogin(req);
    return apiError(401, 'Invalid token or password', { reason: 'deny_unauthenticated' });
  }

  const { sessionToken } = await createSession(who.id);
  clearFailedLogins(req);
  recordAuthEvent(req, eventType, who.id);

  const res = NextResponse.json({
    success: true,
    principal: {
      id: who.id,
      name: who.name,
      kind: who.kind,
      role: who.role,
      ...(who.ldapUid ? { ldapUid: who.ldapUid } : {}),
      ...(Array.isArray(who.ldapGroups) ? { ldapGroups: who.ldapGroups } : {})
    }
  });
  res.cookies.set(SESSION_COOKIE_NAME, sessionToken, sessionCookieOptions(req));
  return res;
}

/**
 * Logout: revoke the presented session and clear the cookie
 */
export async function DELETE(req: Request) {
  const sessionId = extractSessionId(req);
  if (sessionId) {
    await revokeSession(sessionId);
    recordAuthEvent(req, 'session_revoked', null);
  }
  const res = NextResponse.json({ success: true, ok: true });
  res.cookies.set(SESSION_COOKIE_NAME, '', { ...sessionCookieOptions(req), maxAge: 0 });
  return res;
}
