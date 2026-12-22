import * as jose from 'jose';

let cachedJwks = null;
let cachedIssuer = null;

/**
 * Get OIDC configuration from environment
 */
export function getOidcConfig() {
  const issuer = process.env.VIGILANTE_OIDC_ISSUER;
  const clientId = process.env.VIGILANTE_OIDC_CLIENT_ID;
  if (!issuer || !clientId) return null;
  return { issuer, clientId };
}

/**
 * Reset cached JWKS
 */
export function resetOidcCache() {
  cachedJwks = null;
  cachedIssuer = null;
}

function normalizeIssuer(value) {
  return typeof value === 'string' ? value.replace(/\/+$/, '') : value;
}

function isHttpsOrLoopback(url) {
  return (
    url.protocol === 'https:' ||
    (url.protocol === 'http:' &&
      (url.hostname === 'localhost' || url.hostname === '127.0.0.1' || url.hostname === '::1'))
  );
}

/**
 * Verify an incoming Bearer token against the configured OIDC issuer.
 * V43 hardening: discovery preserves the issuer path (tenant issuers),
 * the discovered issuer must match the configured issuer, jwks_uri must
 * be https and same-origin (unless VIGILANTE_OIDC_ALLOW_CROSS_ORIGIN_JWKS=1
 * for IdPs that host keys elsewhere), fetches time out, algorithms are
 * pinned to asymmetric ones. AB-21: exp/iat/sub are required claims
 * with a maximum token age (jose otherwise accepts a token with no exp
 * forever), and principals match on sub ONLY — the old sub-OR-verified-
 * email match conflated two identity namespaces into one field.
 * @param {string} token - Raw JWT string
 * @param {Object} store - Authz store
 * @returns {Promise<Object|null>} - Matched principal or null
 */
export async function verifyOidcToken(token, store) {
  const config = getOidcConfig();
  if (!config || !token) return null;

  try {
    const issuer = normalizeIssuer(config.issuer);
    const issuerUrl = new URL(issuer);
    if (!isHttpsOrLoopback(issuerUrl)) return null;

    if (!cachedJwks || cachedIssuer !== issuer) {
      // Append, don't resolve against '/': a leading slash would drop
      // the issuer path and discover the wrong tenant.
      const wellKnownUrl = `${issuer}/.well-known/openid-configuration`;
      const res = await fetch(wellKnownUrl, {
        signal: AbortSignal.timeout(5000),
        redirect: 'error'
      });
      if (!res.ok) {
        throw new Error(`OIDC discovery failed: ${res.status} ${res.statusText}`);
      }
      const text = await res.text();
      if (text.length > 256 * 1024) throw new Error('OIDC discovery response too large');
      const discovery = JSON.parse(text);
      if (normalizeIssuer(discovery.issuer) !== issuer) {
        throw new Error('OIDC discovery issuer does not match configured issuer');
      }
      if (!discovery.jwks_uri) {
        throw new Error('OIDC discovery response missing jwks_uri');
      }
      const jwksUrl = new URL(discovery.jwks_uri);
      if (!isHttpsOrLoopback(jwksUrl)) {
        throw new Error('OIDC jwks_uri must be https');
      }
      if (
        jwksUrl.origin !== issuerUrl.origin &&
        process.env.VIGILANTE_OIDC_ALLOW_CROSS_ORIGIN_JWKS !== '1'
      ) {
        throw new Error('OIDC jwks_uri is cross-origin; set VIGILANTE_OIDC_ALLOW_CROSS_ORIGIN_JWKS=1 to allow');
      }
      cachedJwks = jose.createRemoteJWKSet(jwksUrl, {
        timeoutDuration: 5000,
        cooldownDuration: 30000
      });
      cachedIssuer = issuer;
    }

    const maxTokenAge =
      typeof process.env.VIGILANTE_OIDC_MAX_TOKEN_AGE === 'string' &&
      process.env.VIGILANTE_OIDC_MAX_TOKEN_AGE.trim()
        ? process.env.VIGILANTE_OIDC_MAX_TOKEN_AGE.trim()
        : '1h';
    const { payload } = await jose.jwtVerify(token, cachedJwks, {
      issuer,
      audience: config.clientId,
      algorithms: ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512'],
      clockTolerance: 60,
      requiredClaims: ['exp', 'iat', 'sub'],
      maxTokenAge
    });

    const subject = payload.sub;
    if (!subject || typeof subject !== 'string') return null;

    // AB-21: sub-only match. oidcSubject uniqueness is enforced on
    // add/update (engine/authz.js); if a legacy store still holds
    // duplicates, fail closed instead of picking the first.
    const matches = store.principals.filter(
      p => p.oidcSubject && !p.disabled && p.oidcSubject === subject
    );
    if (matches.length !== 1) return null;
    return matches[0];
  } catch (err) {
    return null;
  }
}
