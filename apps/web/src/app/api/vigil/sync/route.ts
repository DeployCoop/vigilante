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

export async function GET(request: Request) {
  const denied = await authorizeRequest(request, 'modules:read');
  if (denied) return denied;

  try {
    const url = new URL(request.url);
    const config = loadConfig();
    const namespace = url.searchParams.get('namespace') || 'vigil-soc';
    const releaseName = url.searchParams.get('releaseName') || defaultReleaseForNamespace(namespace);
    const clusterName = url.searchParams.get('clusterName') || config.defaults?.clusterName || 'vigilante-dev';
    const provider = url.searchParams.get('provider') || config.defaults?.clusterProvider || null;

    const status = await getVigilLdapSyncStatus({
      namespace,
      releaseName,
      clusterName,
      provider
    });

    return NextResponse.json({
      success: true,
      ...status
    });
  } catch (err: unknown) {
    return NextResponse.json(
      { success: false, error: errorMessage(err) },
      { status: 500 }
    );
  }
}

export async function POST(request: Request) {
  const denied = await authorizeRequest(request, 'modules:deploy');
  if (denied) return denied;

  try {
    const body = await request.json().catch(() => ({})) as Record<string, unknown>;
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
    const mode = body.mode === 'bootstrap' ? 'bootstrap' : 'sync';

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
      return NextResponse.json({
        success: true,
        mode: 'bootstrap',
        ...safeBootstrap,
        hasScimToken: Boolean(_redacted)
      });
    }

    const result = await syncLdapGroupToVigilSoc({
      namespace,
      releaseName,
      clusterName,
      provider,
      dryRun
    });

    return NextResponse.json({
      success: true,
      mode: 'sync',
      ...result
    });
  } catch (err: unknown) {
    return NextResponse.json(
      { success: false, error: errorMessage(err) },
      { status: 500 }
    );
  }
}
