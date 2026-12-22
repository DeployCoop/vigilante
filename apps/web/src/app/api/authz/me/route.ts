import { NextResponse } from 'next/server';
import { buildAbilityFor, getBootstrapToken } from 'vigilante_lib/engine/authz.js';
import {
  recordAuthEvent,
  resolveAuthzContext,
  resolveVigilanteLdapConfig,
  SESSION_COOKIE_NAME,
  sessionCookieOptions
} from '@/lib/authz';
import { apiError } from '@/lib/route-error';

export const dynamic = 'force-dynamic';

/**
 * Returns the caller's principal and their CASL rules in packed form so
 * the UI can gate controls with the exact rules the API enforces.
 * Doubles as the "who am I" probe for the login flow.
 */
export async function GET(req: Request) {
  const ctx = await resolveAuthzContext(req);
  const ldapCfg = resolveVigilanteLdapConfig();
  // LDAP internals (URI, base DN, source, break-glass flag) go only to
  // owner/admin principals (R60). PR #21 gated them to authenticated
  // callers; any authenticated viewer could still read directory
  // infrastructure details. Everyone else — anonymous callers (including
  // the login probe, which only needs to know LDAP login exists) and
  // non-admin principals — gets just `enabled`.
  // NEW-2: a disabled principal gets no identity surface at all — no
  // principal, no CASL rules, no LDAP internals (decide() already denied
  // its actions; me was still serving it as a live identity).
  const isPrivileged =
    !!ctx.principal &&
    !ctx.principal.disabled &&
    (ctx.principal.role === 'owner' || ctx.principal.role === 'admin');
  const ldapSummary = !ldapCfg.enabled
    ? undefined
    : ctx.principal && isPrivileged
      ? {
          enabled: true,
          uri: ldapCfg.uri,
          baseDN: ldapCfg.baseDN,
          source: ldapCfg.source,
          allowLocalBreakGlass: ldapCfg.allowLocalBreakGlass
        }
      : { enabled: true };

  if (ctx.expiredSession) {
    recordAuthEvent(req, 'session_expired', null);
  }

  if (ctx.loaded.state === 'disabled') {
    return NextResponse.json({
      authzEnabled: false,
      principal: null,
      localBoard: false,
      rules: [],
      ...(ldapSummary ? { ldap: ldapSummary } : {})
    });
  }

  if (ctx.loaded.state === 'invalid') {
    return apiError(500, 'Authorization store is invalid', {
      reason: 'deny_invalid_store',
      route: 'GET /api/authz/me'
    });
  }

  const store = ctx.loaded.store || { principals: [] };

  if (!ctx.principal) {
    // Bootstrap mode: empty store + local request = implicit local board
    if (store.principals.length === 0 && ctx.localBoard) {
      // R03: mint the one-time bootstrap token now (idempotent, logged
      // prominently once) so the operator can read it from the server log
      // before attempting POST /api/authz/init. The token is never returned
      // in a response.
      getBootstrapToken();
      return NextResponse.json({
        authzEnabled: false,
        principal: null,
        localBoard: true,
        rules: [],
        ...(ldapSummary ? { ldap: ldapSummary } : {})
      });
    }

    const reason = ctx.unknownPrincipal ? 'deny_unknown_principal' : 'deny_unauthenticated';
    const res = apiError(
      401,
      reason === 'deny_unknown_principal'
        ? 'Identity is not provisioned as a principal'
        : 'Authentication required',
      { reason, ...(ldapSummary ? { ldap: ldapSummary } : {}) }
    );

    if (ctx.expiredSession) {
      res.cookies.set(SESSION_COOKIE_NAME, '', {
        ...sessionCookieOptions(req),
        maxAge: 0
      });
    }
    return res;
  }

  if (ctx.principal.disabled) {
    return apiError(403, 'Principal is disabled', { reason: 'deny_disabled_principal' });
  }

  const { id, name, kind, role, ldapUid, ldapGroups } = ctx.principal;
  const ability = buildAbilityFor(ctx.principal);

  return NextResponse.json({
    authzEnabled: true,
    principal: {
      id,
      name,
      kind,
      role,
      ...(ldapUid ? { ldapUid } : {}),
      ...(Array.isArray(ldapGroups) ? { ldapGroups } : {})
    },
    localBoard: ctx.localBoard,
    rules: ability.rules,
    ...(ldapSummary ? { ldap: ldapSummary } : {})
  });
}
