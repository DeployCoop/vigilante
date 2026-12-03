import { NextResponse } from 'next/server';
import type { NextRequest } from 'next/server';

/**
 * Security Middleware for Vigilante Web Ops
 *
 * 1. Restricts mutating requests (POST, PUT, DELETE, PATCH) on /api/* routes
 * 2. Enforces CSRF / Origin validation against host / localhost / loopback
 * 3. Enforces optional token authentication if VIGILANTE_API_TOKEN is defined
 * 4. Defers vigilante_session cookie or vig_-prefixed tokens to route guards
 * 5. Redirects unauthenticated browsers from pages other than `/` to `/`
 *    (presence check only — full session validation lives in the per-route
 *    authorizeRequest guards; middleware cannot read the authz store from
 *    the Edge Runtime)
 */

/**
 * Constant-time string comparison without node:crypto (middleware runs in
 * the Edge Runtime). Used for the VIGILANTE_API_TOKEN gate so a wrong token
 * is not distinguishable by timing (R26).
 */
function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export function middleware(request: NextRequest) {
  const { pathname } = request.nextUrl;

  // Protect mutating API endpoints
  if (pathname.startsWith('/api/') && ['POST', 'PUT', 'DELETE', 'PATCH'].includes(request.method)) {
    // 1. Optional API Token Gate
    const requiredToken = process.env.VIGILANTE_API_TOKEN;
    if (requiredToken) {
      const authHeader = request.headers.get('authorization');
      const customTokenHeader = request.headers.get('x-vigilante-token');
      const bearerToken = authHeader?.startsWith('Bearer ') ? authHeader.substring(7) : null;
      const sessionCookie = request.cookies.get('vigilante_session')?.value;

      // If browser session cookie is present, defer to route guards
      if (sessionCookie) {
        return NextResponse.next();
      }

      // If principal token (vig_-prefixed) is present, defer to route guards
      const presented = bearerToken ?? customTokenHeader;
      if (presented && presented.startsWith('vig_')) {
        return NextResponse.next();
      }

      // Either header may carry the token; pass if either matches.
      const bearerOk = !!bearerToken && timingSafeEqual(bearerToken, requiredToken);
      const customOk = !!customTokenHeader && timingSafeEqual(customTokenHeader, requiredToken);
      if (!bearerOk && !customOk) {
        return NextResponse.json(
          {
            success: false,
            error: 'Unauthorized: Missing or invalid API token',
            details: {
              code: 'unauthenticated',
              message: 'Unauthorized: Missing or invalid API token'
            }
          },
          { status: 401 }
        );
      }
    }

    // 2. CSRF & Origin Verification
    const origin = request.headers.get('origin');
    const host = request.headers.get('host');

    if (origin && host) {
      try {
        const originUrl = new URL(origin);
        const hostWithoutPort = host.split(':')[0];
        const isLocalhost = ['localhost', '127.0.0.1', '::1', '[::1]'].includes(originUrl.hostname);
        const matchesHost = originUrl.host === host || originUrl.hostname === hostWithoutPort;

        if (!isLocalhost && !matchesHost) {
          return NextResponse.json(
            {
              success: false,
              error: 'Forbidden: Cross-site request rejected by CSRF origin guard',
              details: {
                code: 'forbidden',
                message: 'Forbidden: Cross-site request rejected by CSRF origin guard'
              }
            },
            { status: 403 }
          );
        }
      } catch {
        return NextResponse.json(
          {
            success: false,
            error: 'Forbidden: Malformed request origin header',
            details: {
              code: 'forbidden',
              message: 'Forbidden: Malformed request origin header'
            }
          },
          { status: 403 }
        );
      }
    }
  }

  // Server-side page guard (R28). Pages were previously protected only by a
  // dismissible client-side prompt: any unauthenticated visitor received the
  // full page shell. Middleware cannot validate sessions (Edge Runtime has no
  // access to the authz store on disk — full validation stays in the
  // per-route authorizeRequest guards), but it can enforce that a browser
  // with no credential at all does not get past the entry point: redirect to
  // `/`, where the sign-in/bootstrap prompt lives. Presence check only — a
  // stale or forged cookie still passes here and is rejected by the API
  // routes, which is why a page renders no data without them.
  if (!pathname.startsWith('/api/') && request.method === 'GET') {
    // Static assets and files are not pages.
    const lastSegment = pathname.split('/').pop() ?? '';
    if (
      pathname.startsWith('/_next') ||
      pathname === '/favicon.ico' ||
      lastSegment.includes('.')
    ) {
      return NextResponse.next();
    }
    // Authz disabled: there is no login to redirect to; skip the guard.
    if (process.env.VIGILANTE_AUTHZ === 'off' || process.env.VIGILANTE_AUTHZ === '0') {
      return NextResponse.next();
    }
    // `/` is the sign-in/bootstrap entry point.
    if (pathname === '/') {
      return NextResponse.next();
    }
    const sessionCookie = request.cookies.get('vigilante_session')?.value;
    const authHeader = request.headers.get('authorization');
    const customTokenHeader = request.headers.get('x-vigilante-token');
    const presented =
      (authHeader?.startsWith('Bearer ') ? authHeader.substring(7) : null) ??
      customTokenHeader;
    if (sessionCookie || presented) {
      return NextResponse.next();
    }
    const url = request.nextUrl.clone();
    url.pathname = '/';
    url.search = '';
    return NextResponse.redirect(url);
  }

  return NextResponse.next();
}

export const config = {
  matcher: ['/api/:path*', '/((?!_next|favicon.ico).*)'],
};
