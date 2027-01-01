import { NextResponse } from 'next/server';
import { readJsonBodyWithLimit } from '@/lib/request-body';
import {
  loadAuthzStore,
  resolvePrincipalByToken,
  resolvePrincipalByNameAndPassword,
  createSession,
  revokeSession,
  syncLdapPrincipal,
  ensureBootstrapOwnerPrincipal,
  BOOTSTRAP_OWNER_ID,
  MIN_BOOTSTRAP_TOKEN_LENGTH,
  MAX_SESSION_RENEWALS,
  SESSION_ABSOLUTE_TTL_MS
} from 'vigilante_lib/engine/authz.js';
import {
  resolveVigilanteLdapConfig,
  authenticateLdapUser
} from 'vigilante_lib/engine/authz-ldap.js';
import {
  SESSION_COOKIE_NAME,
  createAttemptLimiter,
  extractSessionId,
  recordAuthEvent,
  resolveAuthzContext,
  sessionCookieOptions,
  timingSafeEqual
} from '@/lib/authz';
import { apiError } from '@/lib/route-error';

export const dynamic = 'force-dynamic';

/**
 * Login rate limit (R24, CDE-14). Keyed on the peer address (forwarding
 * headers only under VIGILANTE_TRUST_PROXY=1) — the old raw
 * x-forwarded-for key was spoofable on a directly exposed server, and
 * the map grew unboundedly on unique spoofed keys. Bounded + pruned
 * via createAttemptLimiter. Failed attempts only; success clears.
 */
const loginLimiter = createAttemptLimiter(10, 10 * 60 * 1000);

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
  // NEW-1: a session cookie alone may renew only within the absolute
  // window from the original credential proof and a bounded number of
  // times; the presented session is revoked on renewal so a stolen
  // cookie cannot fork an indefinite chain. Fresh credentials (token /
  // bootstrap / OIDC header, or a credential body below) start a new
  // chain. Previously any authenticated caller got a fresh 12h session
  // forever, and revoking the original did not kill renewals.
  let renewal: { authAt: string; renewals: number } | null = null;
  if (who && ctx.authMethod === 'session') {
    const authAt = ctx.session?.authAt || ctx.session?.createdAt;
    const renewals = ctx.session?.renewals ?? 0;
    const withinAbsolute =
      !!authAt && Date.now() < new Date(authAt).getTime() + SESSION_ABSOLUTE_TTL_MS;
    if (withinAbsolute && renewals < MAX_SESSION_RENEWALS) {
      renewal = { authAt: authAt as string, renewals: renewals + 1 };
      eventType = 'session_renewed';
    } else {
      // Fall through to credential verification; without credentials
      // this returns 401 and the caller must re-authenticate.
      who = null;
      recordAuthEvent(req, 'session_renewal_refused', ctx.principal?.id ?? null);
    }
  }

  if (!who) {
    if (loginLimiter.remaining(req) <= 0) {
      return apiError(429, 'Too many failed login attempts. Try again later.', {
        reason: 'rate_limited'
      });
    }
    const parsedBody = await readJsonBodyWithLimit(req, 64 * 1024, { allowInvalidJson: true });
    if (parsedBody.response) return parsedBody.response;
    const body = (parsedBody.body ?? {}) as Record<string, unknown>;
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
            loginLimiter.recordFailure(req);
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
          loginLimiter.recordFailure(req);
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
        loginLimiter.recordFailure(req);
        return apiError(401, 'Invalid username or password', {
          reason: 'deny_unauthenticated'
        });
      }
    }

    // 2. Local token or break-glass password flow
    if (!who) {
      const hasRealPrincipals = store.principals.some(p => p.id !== BOOTSTRAP_OWNER_ID);
      if (!hasRealPrincipals) {
        return apiError(409, 'Authorization is not initialized yet.', { reason: 'authz_not_enabled' });
      }

      const secret =
        typeof body?.token === 'string' && body.token.trim()
          ? body.token.trim()
          : password;

      if (secret) {
        // AB-10: sha256 token lookup only — no scrypt fan-out over every
        // password principal for an unnamed secret.
        let principal = resolvePrincipalByToken(store, secret);
        if (!principal && username && password) {
          // Password login requires a named principal; one async scrypt.
          principal = await resolvePrincipalByNameAndPassword(store, username, password);
        }
        if (principal) {
          if (principal.disabled) {
            loginLimiter.recordFailure(req);
            return apiError(403, 'Principal is disabled', { reason: 'deny_disabled_principal' });
          }
          if (!username || principal.name.toLowerCase() === username.toLowerCase() ||
              (principal.ldapUid && principal.ldapUid.toLowerCase() === username.toLowerCase())) {
            who = principal;
          }
        } else if (
          process.env.VIGILANTE_API_TOKEN &&
          process.env.VIGILANTE_API_TOKEN.length >= MIN_BOOTSTRAP_TOKEN_LENGTH &&
          timingSafeEqual(secret, process.env.VIGILANTE_API_TOKEN)
        ) {
          // AB-20: honor the store record (disabled bootstrap-owner
          // stays disabled); materialize only into an initialized
          // store; audit every use.
          recordAuthEvent(req, 'bootstrap_token_used', BOOTSTRAP_OWNER_ID);
          const existing = store.principals.find(p => p.id === BOOTSTRAP_OWNER_ID);
          const boot = existing || (await ensureBootstrapOwnerPrincipal());
          if (boot.disabled) {
            loginLimiter.recordFailure(req);
            return apiError(403, 'Principal is disabled', { reason: 'deny_disabled_principal' });
          }
          who = boot;
        }
      }
    }
  }

  if (!who) {
    loginLimiter.recordFailure(req);
    return apiError(401, 'Invalid token or password', { reason: 'deny_unauthenticated' });
  }

  const { sessionToken } = await createSession(
    who.id,
    undefined,
    renewal ? { authAt: renewal.authAt, renewals: renewal.renewals } : {}
  );
  if (renewal) {
    const presented = extractSessionId(req);
    if (presented) await revokeSession(presented);
  }
  loginLimiter.clear(req);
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
