import { NextResponse } from 'next/server';
import { readJsonBodyWithLimit } from '@/lib/request-body';
import {
  loadAuthzStore,
  initOwner,
  verifyBootstrapToken,
  consumeBootstrapToken,
  MIN_PASSWORD_LENGTH
} from 'vigilante_lib/engine/authz.js';
import { setupCertificates } from 'vigilante_lib/engine/certs.js';
import { createAttemptLimiter, isLocalBoardRequest } from '@/lib/authz';
import { apiError, routeError } from '@/lib/route-error';

export const dynamic = 'force-dynamic';

// CDE-14: bootstrap-token guesses are throttled per client (peer-keyed,
// bounded map), on top of the engine's attempt cap + lockout (AB-8).
const initLimiter = createAttemptLimiter(10, 10 * 60 * 1000);

export async function POST(req: Request) {
  try {
    const loaded = loadAuthzStore();

    const needsBootstrap = loaded.state !== 'ready' || (loaded.store?.principals?.length || 0) === 0;
    if (needsBootstrap && !isLocalBoardRequest(req)) {
      return apiError(
        403,
        'Authorization bootstrap is only available from the local board (loopback). Enable authz locally first, or use `vigilante authz init` on the host.',
        { reason: 'bootstrap_requires_local_board' }
      );
    }

    if (loaded.state === 'ready' && (loaded.store?.principals?.length || 0) > 0) {
      return apiError(
        409,
        'Authorization is already initialized. Use POST /api/authz/principals to add principals.',
        { reason: 'authz_already_initialized' }
      );
    }

    const parsedBody = await readJsonBodyWithLimit(req, 64 * 1024, { allowInvalidJson: true });
    if (parsedBody.response) return parsedBody.response;
    const body = (parsedBody.body ?? {}) as Record<string, unknown>;

    // R03: loopback alone no longer proves anything — any local process or
    // browser tab could hit this endpoint on a fresh install. Require the
    // one-time bootstrap token: minted by the server while the store is
    // empty and logged prominently once (see getBootstrapToken), or set by
    // the operator as VIGILANTE_BOOTSTRAP_TOKEN. The token is checked before
    // any owner is created and is honored only while the store is empty.
    const bootstrapToken =
      typeof body.bootstrapToken === 'string' && body.bootstrapToken.trim()
        ? body.bootstrapToken.trim()
        : null;
    if (!bootstrapToken) {
      return apiError(
        403,
        'Bootstrap token required. Read it from the server log (minted at startup while the authz store is empty) or set VIGILANTE_BOOTSTRAP_TOKEN.',
        { reason: 'bootstrap_token_required' }
      );
    }
    if (initLimiter.remaining(req) <= 0) {
      return apiError(429, 'Too many failed bootstrap attempts. Try again later.', {
        reason: 'rate_limited'
      });
    }
    if (!verifyBootstrapToken(bootstrapToken)) {
      initLimiter.recordFailure(req);
      return apiError(403, 'Bootstrap token is invalid or expired.', {
        reason: 'bootstrap_token_invalid'
      });
    }
    initLimiter.clear(req);

    const name = typeof body.name === 'string' && body.name.trim() ? body.name.trim() : 'Owner';
    const customPassword =
      typeof body.password === 'string' && body.password.trim()
        ? body.password.trim()
        : typeof body.token === 'string' && body.token.trim()
          ? body.token.trim()
          : null;

    if (customPassword && customPassword.length < MIN_PASSWORD_LENGTH) {
      return apiError(400, `Password must be at least ${MIN_PASSWORD_LENGTH} characters.`, {
        reason: 'password_too_short'
      });
    }

    const res = await initOwner({ name, password: customPassword || undefined });

    // The store is non-empty now, so the bootstrap token is expired;
    // clear the minted one as belt-and-braces.
    consumeBootstrapToken();

    // Setup local TLS certs for domain if possible
    try {
      await setupCertificates('vigilante.local', { clusterName: 'vigilante-dev' });
    } catch {
      // Non-fatal if mkcert is missing
    }

    return NextResponse.json(
      {
        success: true,
        principal: res.principal,
        token: res.secret,
        isCustomPassword: res.isCustomPassword
      },
      { status: 201 }
    );
  } catch (err) {
    return routeError(err, { route: 'POST /api/authz/init' });
  }
}
