import { NextResponse } from 'next/server';
import { getArtexFindings, readArtexCache } from 'vigilante_lib/engine/artex.js';
import { authorizeRequest } from '@/lib/authz';
import { publicErrorMessage } from '@/lib/envelope';

export const dynamic = 'force-dynamic';

export async function GET(req: Request) {
  const denied = await authorizeRequest(req, 'scans:read', { moduleId: 'artex' });
  if (denied) return denied;

  try {
    const { searchParams } = new URL(req.url);
    const campaignId = searchParams.get('campaignId') || null;
    const severity = searchParams.get('severity') || null;
    const sync = searchParams.get('sync') === '1' || searchParams.get('sync') === 'true';
    if (sync) {
      // Sync writes the local cache: a write, gated as artex:run, not read (V05).
      const syncDenied = await authorizeRequest(req, 'artex:run', { moduleId: 'artex' });
      if (syncDenied) return syncDenied;
    }

    try {
      const result = await getArtexFindings({ campaignId, severity, sync, allowSyntheticFallback: false });
      return NextResponse.json({
        success: true, cached: false, stale: false,
        findings: result.findings, count: result.count, url: result.url,
        syncedAt: result.syncedAt, synthetic: result.synthetic,
        cacheWritten: Boolean(result.cacheWritten)
      });
    } catch (err: unknown) {
      const cached = readArtexCache();
      if (cached) {
        // Honest stale response: 502, filters applied to the cache in memory,
        // explicit fields (cached keys can never override success/cached).
        const findings = cached.findings.filter(
          (f: { campaignId?: string | null; severity?: string }) =>
            (!campaignId || f.campaignId === campaignId) &&
            (!severity || f.severity === severity.toLowerCase())
        );
        return NextResponse.json(
          {
            success: false, cached: true, stale: true, synthetic: cached.synthetic,
            error: 'ARTEX upstream unavailable; showing stale cached findings',
            findings, count: findings.length, url: cached.url, syncedAt: cached.syncedAt
          },
          { status: 502 }
        );
      }
      return NextResponse.json(
        {
          success: false, cached: false, stale: false, synthetic: true,
          error: publicErrorMessage(err), findings: [], count: 0
        },
        { status: 502 }
      );
    }
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}
