import { NextRequest, NextResponse } from 'next/server';
import { syncOpenCtiIndicators } from 'vigilante_lib/engine/opencti.js';
import { authorizeRequest } from '@/lib/authz';
import { publicErrorMessage } from '@/lib/envelope';

export const dynamic = 'force-dynamic';

export async function POST(req: NextRequest) {
  const denied = await authorizeRequest(req, 'telemetry:write');
  if (denied) return denied;

  try {
    const body = await req.json().catch(() => ({}));
    const since = typeof body?.since === 'string' && body.since ? body.since : undefined;
    // fullRefresh ignores the watermark and replaces the cache outright,
    // which is the only way to drop indicators deleted on the instance
    // (they appear in no delta) — see R31 in the engine.
    const fullRefresh = body?.fullRefresh === true;
    const result = await syncOpenCtiIndicators({ since, fullRefresh });
    return NextResponse.json({ success: true, ...result });
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}
