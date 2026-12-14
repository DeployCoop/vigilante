import { NextResponse } from 'next/server';
import { loadConfig } from 'vigilante_lib/engine/config.js';
import {
  bootstrapVigilSsoAndScim,
  getVigilLdapSyncStatus,
  syncLdapGroupToVigilSoc
} from 'vigilante_lib/engine/vigil-sync.js';
import { authorizeRequest } from '@/lib/authz';
import { errorMessage } from '@/lib/envelope';

export const dynamic = 'force-dynamic';

function defaultReleaseForNamespace(namespace: string): string {
  if (namespace === 'vigil-local') return 'vigil-local';
  if (namespace === 'default' || namespace === 'vigil-soc') return 'vigil';
  return `${namespace}-vigil`;
}

function defaultIngressHostForNamespace(namespace: string, domain: string): string {
  if (namespace === 'vigil-local') return `vigil-local.${domain}`;
  if (namespace === 'default' || namespace === 'vigil-soc') return `vigil.${domain}`;
  return `${namespace}-vigil.${domain}`;
}

// V20: inputs are validated before they reach SSO/SCIM bootstrap.
// Namespace/release/cluster are DNS labels; provider is an enum;
// domain is a DNS hostname. Previously all were unvalidated strings
// an operator could aim at any namespace/cluster/issuer.
const DNS_LABEL_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const DNS_HOSTNAME_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i;

function badRequest(message: string) {
  return NextResponse.json({ success: false, error: message }, { status: 400 });
}

function validateTarget(input: {
  namespace: string;
  releaseName: string;
  clusterName: string;
  provider: string | null;
  domain?: string;
}): string | null {
  if (!DNS_LABEL_RE.test(input.namespace)) return `Invalid namespace '${input.namespace}'.`;
  if (!DNS_LABEL_RE.test(input.releaseName)) return `Invalid releaseName '${input.releaseName}'.`;
  if (!DNS_LABEL_RE.test(input.clusterName)) return `Invalid clusterName '${input.clusterName}'.`;
  if (input.provider !== null && input.provider !== 'k3s' && input.provider !== 'k3d') {
    return `Invalid provider '${input.provider}': expected 'k3s' or 'k3d'.`;
  }
  if (input.domain !== undefined && !DNS_HOSTNAME_RE.test(input.domain)) {
    return `Invalid domain '${input.domain}'.`;
  }
  return null;
}

export async function GET(request: Request) {
  // Member list + sync summary are identity data: operator-level
  // (modules:deploy), not viewer (modules:read).
  const denied = await authorizeRequest(request, 'modules:deploy');
  if (denied) return denied;

  try {
    const url = new URL(request.url);
    const config = loadConfig();
    const namespace = url.searchParams.get('namespace') || 'vigil-soc';
    const releaseName = url.searchParams.get('releaseName') || defaultReleaseForNamespace(namespace);
    const clusterName = url.searchParams.get('clusterName') || config.defaults?.clusterName || 'vigilante-dev';
    const provider = url.searchParams.get('provider') || config.defaults?.clusterProvider || null;

    const invalid = validateTarget({ namespace, releaseName, clusterName, provider });
    if (invalid) return badRequest(invalid);
    // Scoped grants: re-check against the concrete target (V20).
    const scopedDenied = await authorizeRequest(request, 'modules:deploy', { moduleId: 'vigil-soc', namespace, clusterName });
    if (scopedDenied) return scopedDenied;

    const status = await getVigilLdapSyncStatus({
      namespace,
      releaseName,
      clusterName,
      provider
    });

    const ok = !status.ldapError && !status.clusterError && !status.stateError;
    return NextResponse.json(
      {
        success: ok,
        ...status
      },
      { status: ok ? 200 : 207 }
    );
  } catch (err: unknown) {
    return NextResponse.json(
      { success: false, error: errorMessage(err) },
      { status: 500 }
    );
  }
}

export async function POST(request: Request) {
  // Authenticate/authorize before parsing the body; bootstrap then
  // requires the additional admin permission below.
  const deniedBase = await authorizeRequest(request, 'modules:deploy');
  if (deniedBase) return deniedBase;
  try {
    const body = await request.json().catch(() => null) as Record<string, unknown> | null;
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return badRequest('JSON object body is required.');
    }
    // Reject fields that would redirect stored credentials (V29):
    // this route never accepts SCIM/LDAP endpoint overrides.
    for (const forbidden of ['scimBaseUrl', 'scimToken', 'ldapOverrides', 'forceMassDeactivation', 'fetchImpl']) {
      if (forbidden in body) return badRequest(`Field '${forbidden}' is not accepted.`);
    }
    const mode = body.mode === undefined ? 'sync' : body.mode;
    if (mode !== 'sync' && mode !== 'bootstrap') {
      return badRequest(`Invalid mode '${String(mode)}': expected 'sync' or 'bootstrap'.`);
    }
    if (body.remint !== undefined && typeof body.remint !== 'boolean') {
      return badRequest('remint must be a boolean.');
    }
    if (body.dryRun !== undefined && typeof body.dryRun !== 'boolean') {
      return badRequest('dryRun must be a boolean.');
    }
    if (body.remint && mode !== 'bootstrap') {
      return badRequest('remint is only valid with mode=bootstrap.');
    }

    // V20: bootstrap/remint rewrites the SSO trust anchor, creates/
    // promotes the break-glass admin, and rotates the directory-sync
    // token — identity administration, gated by
    // users:manage_permissions (owner role only in engine/authz.js;
    // admin/operator/webhook/viewer do not hold it).
    // Plain sync remains modules:deploy.
    if (mode === 'bootstrap') {
      const denied = await authorizeRequest(request, 'users:manage_permissions');
      if (denied) return denied;
    }

    const config = loadConfig();
    const namespace = typeof body.namespace === 'string' && body.namespace.trim()
      ? body.namespace.trim()
      : 'vigil-soc';
    const releaseName = typeof body.releaseName === 'string' && body.releaseName.trim()
      ? body.releaseName.trim()
      : defaultReleaseForNamespace(namespace);
    const clusterName = typeof body.clusterName === 'string' && body.clusterName.trim()
      ? body.clusterName.trim()
      : config.defaults?.clusterName || 'vigilante-dev';
    const provider = typeof body.provider === 'string' && body.provider.trim()
      ? body.provider.trim()
      : config.defaults?.clusterProvider || null;
    const domain = typeof body.domain === 'string' && body.domain.trim()
      ? body.domain.trim()
      : config.defaults?.domain || 'vigilante.local';
    const dryRun = Boolean(body.dryRun);
    // Scoped grants: re-check against the concrete target (V20).
    const scopeTarget = { moduleId: 'vigil-soc', namespace, clusterName };
    const scopedDenied = await authorizeRequest(request, 'modules:deploy', scopeTarget);
    if (scopedDenied) return scopedDenied;
    if (mode === 'bootstrap') {
      const scopedAdminDenied = await authorizeRequest(request, 'users:manage_permissions', scopeTarget);
      if (scopedAdminDenied) return scopedAdminDenied;
    }

    const invalid = validateTarget({ namespace, releaseName, clusterName, provider, domain });
    if (invalid) return badRequest(invalid);

    if (mode === 'bootstrap') {
      const ingressHost = defaultIngressHostForNamespace(namespace, domain);
      const bootstrapRes = await bootstrapVigilSsoAndScim({
        namespace,
        releaseName,
        ingressHost,
        domain,
        clusterName,
        provider,
        forceRemint: Boolean(body.remint)
      });
      const { scimToken: _redacted, ...safeBootstrap } = bootstrapRes;
      // V23: success reflects discovery warnings / partial bootstrap.
      const ok = bootstrapRes.ok !== false && !bootstrapRes.discoverWarning;
      return NextResponse.json(
        {
          success: ok,
          mode: 'bootstrap',
          ...safeBootstrap,
          hasScimToken: Boolean(_redacted)
        },
        { status: ok ? 200 : 207 }
      );
    }

    const result = await syncLdapGroupToVigilSoc({
      namespace,
      releaseName,
      clusterName,
      provider,
      dryRun
    });

    const ok = result.ok !== false;
    return NextResponse.json(
      {
        success: ok,
        mode: 'sync',
        ...result
      },
      { status: ok ? 200 : 207 }
    );
  } catch (err: unknown) {
    return NextResponse.json(
      { success: false, error: errorMessage(err) },
      { status: 500 }
    );
  }
}
