import { NextRequest, NextResponse } from 'next/server';
import { pushStixBundleToOpenCti, OPENCTI_MAX_PUSH_OBJECTS, OPENCTI_MAX_PUSH_BUNDLE_BYTES } from 'vigilante_lib/engine/opencti.js';
import { authorizeRequest } from '@/lib/authz';
import { publicErrorMessage } from '@/lib/envelope';
import { readBodyTextWithLimit } from '@/lib/request-body';

export const dynamic = 'force-dynamic';

export async function POST(req: NextRequest) {
  const denied = await authorizeRequest(req, 'telemetry:write');
  if (denied) return denied;

  try {
    // CDE-16: enforce the size limit while streaming (R35 intent) —
    // req.text() buffered the whole body before the check ran.
    const { text: raw, response: capResponse } = await readBodyTextWithLimit(
      req,
      OPENCTI_MAX_PUSH_BUNDLE_BYTES
    );
    if (capResponse) return capResponse;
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
    // CDE-18: allowlist; success reflects per-object failures.
    const ok = result.ok !== false && (!result.failures || result.failures.length === 0);
    return NextResponse.json(
      {
        success: ok,
        ok,
        pushed: result.pushed,
        skipped: result.skipped,
        failures: result.failures
      },
      { status: ok ? 200 : 207 }
    );
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}
