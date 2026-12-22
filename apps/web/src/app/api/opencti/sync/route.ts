import { NextRequest, NextResponse } from 'next/server';
import { syncOpenCtiIndicators } from 'vigilante_lib/engine/opencti.js';
import { authorizeRequest } from '@/lib/authz';
import { publicErrorMessage } from '@/lib/envelope';
import { readJsonBodyWithLimit } from '@/lib/request-body';

export const dynamic = 'force-dynamic';

export async function POST(req: NextRequest) {
  const denied = await authorizeRequest(req, 'telemetry:write');
  if (denied) return denied;

  try {
    const parsed = await readJsonBodyWithLimit(req, 65536, { allowInvalidJson: true });
    if (parsed.response) return parsed.response;
    const body = (parsed.body ?? {}) as Record<string, unknown>;
    const since =
      typeof body?.since === 'string' && body.since && body.since.length <= 64 ? body.since : undefined;
    // fullRefresh ignores the watermark and replaces the cache outright,
    // which is the only way to drop indicators deleted on the instance
    // (they appear in no delta) — see R31 in the engine.
    const fullRefresh = body?.fullRefresh === true;
    const result = await syncOpenCtiIndicators({ since, fullRefresh });
    // CDE-18: allowlist (the cache file path is not disclosed).
    return NextResponse.json({
      success: result.ok !== false,
      ok: result.ok,
      synced: result.synced,
      count: result.count,
      pruned: result.pruned,
      fullRefresh: result.fullRefresh,
      hasMore: result.hasMore,
      syncedAt: result.syncedAt,
      url: result.url
    });
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}
