import { NextRequest, NextResponse } from 'next/server';
import { pushStixBundleToOpenCti, OPENCTI_MAX_PUSH_OBJECTS, OPENCTI_MAX_PUSH_BUNDLE_BYTES } from 'vigilante_lib/engine/opencti.js';
import { authorizeRequest } from '@/lib/authz';
import { publicErrorMessage } from '@/lib/envelope';

export const dynamic = 'force-dynamic';

export async function POST(req: NextRequest) {
  const denied = await authorizeRequest(req, 'telemetry:write');
  if (denied) return denied;

  try {
    // Read the raw body so the size limit (R35) is enforced before parsing:
    // an unbounded JSON body is accepted by req.json() without complaint.
    const raw = await req.text().catch(() => '');
    if (raw.length > OPENCTI_MAX_PUSH_BUNDLE_BYTES) {
      return NextResponse.json(
        { success: false, error: `STIX bundle exceeds the ${OPENCTI_MAX_PUSH_BUNDLE_BYTES}-byte push limit` },
        { status: 413 }
      );
    }
    let body: unknown = {};
    try {
      body = raw ? JSON.parse(raw) : {};
    } catch {
      body = {};
    }
    const bundle = (body as { bundle?: unknown } | null)?.bundle ?? body;
    if (!bundle || typeof bundle !== 'object' || (bundle as { type?: unknown }).type !== 'bundle') {
      return NextResponse.json({ success: false, error: 'Body must be a STIX 2.1 bundle (or { bundle })' }, { status: 400 });
    }
    const objects = (bundle as { objects?: unknown }).objects;
    if (Array.isArray(objects) && objects.length > OPENCTI_MAX_PUSH_OBJECTS) {
      return NextResponse.json(
        { success: false, error: `STIX bundle has ${objects.length} objects, over the ${OPENCTI_MAX_PUSH_OBJECTS}-object push limit` },
        { status: 400 }
      );
    }
    const result = await pushStixBundleToOpenCti(bundle);
    return NextResponse.json({ success: true, ...result });
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}
