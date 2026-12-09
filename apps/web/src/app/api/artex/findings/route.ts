import { NextResponse } from 'next/server';
import { getArtexFindings, readArtexCache } from 'vigilante_lib/engine/artex.js';
import { authorizeRequest } from '@/lib/authz';
import { publicErrorMessage } from '@/lib/envelope';

export const dynamic = 'force-dynamic';

export async function GET(req: Request) {
  const denied = await authorizeRequest(req, 'scans:read');
  if (denied) return denied;

  try {
    const { searchParams } = new URL(req.url);
    const campaignId = searchParams.get('campaignId') || null;
    const severity = searchParams.get('severity') || null;
    const sync = searchParams.get('sync') === '1' || searchParams.get('sync') === 'true';

    try {
      const result = await getArtexFindings({ campaignId, severity, sync, allowSyntheticFallback: false });
      return NextResponse.json({ success: true, cached: false, ...result });
    } catch {
      const cached = readArtexCache();
      if (cached) {
        return NextResponse.json({ success: true, cached: true, ...cached });
      }
      const offline = await getArtexFindings({
        campaignId,
        severity,
        sync: false,
        allowSyntheticFallback: true
      });
      return NextResponse.json({ success: true, cached: false, ...offline });
    }
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}
