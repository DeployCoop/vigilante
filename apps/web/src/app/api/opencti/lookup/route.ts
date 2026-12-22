import { NextResponse } from 'next/server';
import { lookupOpenCtiObservable } from 'vigilante_lib/engine/opencti.js';
import { authorizeRequest } from '@/lib/authz';
import { publicErrorMessage } from '@/lib/envelope';

export const dynamic = 'force-dynamic';

export async function GET(req: Request) {
  const denied = await authorizeRequest(req, 'telemetry:read');
  if (denied) return denied;

  try {
    const { searchParams } = new URL(req.url);
    const value = (searchParams.get('value') || '').trim();
    if (!value || value.length > 2048) {
      return NextResponse.json({ success: false, error: 'Missing ?value= query parameter' }, { status: 400 });
    }
    const result = await lookupOpenCtiObservable(value);
    // CDE-18: explicit field allowlist — engine fields cannot override
    // success or smuggle extra fields (tokens, paths) to the caller.
    return NextResponse.json({
      success: true,
      value: result.value,
      type: result.type,
      found: result.found,
      observables: result.observables,
      indicators: result.indicators,
      checkedAt: result.checkedAt
    });
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}
