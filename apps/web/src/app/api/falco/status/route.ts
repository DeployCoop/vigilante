import { NextResponse } from 'next/server';
import { FalcoModule } from 'vigilante_lib/modules/falco/index.js';
import { loadConfig } from 'vigilante_lib/engine/config.js';
import { authorizeRequest } from '@/lib/authz';
import { publicErrorMessage } from '@/lib/envelope';

export const dynamic = 'force-dynamic';

export async function GET(req: Request) {
  const denied = await authorizeRequest(req, 'telemetry:read');
  if (denied) return denied;

  try {
    const config = loadConfig();

    const clusterName = config.defaults?.clusterName || 'vigilante-dev';
    const domain = config.defaults?.domain || 'vigilante.local';

    const falcoMod = new FalcoModule();
    const status = await falcoMod.status({ domain, clusterName });
    const driver = falcoMod.getDriverInfo();

    return NextResponse.json({
      success: true,
      clusterName,
      domain,
      status,
      driver
    });
  } catch (err: unknown) {
    return NextResponse.json({
      success: false,
      error: publicErrorMessage(err)
    }, { status: 500 });
  }
}
