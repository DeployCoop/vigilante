import { NextResponse } from 'next/server';
import { ArtexModule } from 'vigilante_lib/modules/artex/index.js';
import { checkArtexConnection, readArtexCache } from 'vigilante_lib/engine/artex.js';
import { loadConfig } from 'vigilante_lib/engine/config.js';
import { authorizeRequest } from '@/lib/authz';
import { publicErrorMessage } from '@/lib/envelope';

export const dynamic = 'force-dynamic';

export async function GET(req: Request) {
  const denied = await authorizeRequest(req, 'modules:read', { moduleId: 'artex' });
  if (denied) return denied;

  try {
    const config = loadConfig();
    const clusterName = config.defaults?.clusterName || 'vigilante-dev';
    const domain = config.defaults?.domain || 'vigilante.local';
    const provider = config.defaults?.clusterProvider || null;

    const mod = new ArtexModule();
    const status = await mod.status({ domain, clusterName, provider });
    const runtime = mod.getRuntimeInfo();
    const connection = await checkArtexConnection();
    const cache = readArtexCache();

    return NextResponse.json({
      success: true,
      degraded: status.reachable === false || !connection.connected,
      clusterName,
      domain,
      status,
      runtime,
      connection,
      cache: cache
        ? { count: cache.count, syncedAt: cache.syncedAt, url: cache.url, synthetic: Boolean(cache.synthetic) }
        : null
    });
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}
