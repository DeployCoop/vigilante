import { NextResponse } from 'next/server';
import {
  buildProcessLineageTree,
  detectAnomalousProcessLineage,
  renderAsciiProcessTree
} from 'vigilante_lib/engine/lineage.js';
import { authorizeRequest } from '@/lib/authz';
import { publicErrorMessage } from '@/lib/envelope';

export const dynamic = 'force-dynamic';

export async function GET(req: Request) {
  const denied = await authorizeRequest(req, 'telemetry:read');
  if (denied) return denied;

  try {
    // V35: no fabricated process tree (it previously showed a metadata-IP
    // curl + SA-token cat as if live). Empty until a real source is wired;
    // POST builds a tree from caller-supplied events.
    const sampleEvents: unknown[] = [];

    const tree = buildProcessLineageTree(sampleEvents);
    const anomalies = detectAnomalousProcessLineage(tree);
    const ascii = tree.roots && tree.roots.length > 0 ? renderAsciiProcessTree(tree.roots[0]) : '';

    return NextResponse.json({
      success: true,
      synthetic: false,
      tree,
      anomalies,
      ascii
    });
  } catch (err: unknown) {
    return NextResponse.json(
      {
        success: false,
        error: publicErrorMessage(err)
      },
      { status: 500 }
    );
  }
}

export async function POST(request: Request) {
  const denied = await authorizeRequest(request, 'telemetry:write');
  if (denied) return denied;

  try {
    const declared = Number(request.headers.get('content-length') || 0);
    if (declared > 1024 * 1024) {
      return NextResponse.json({ success: false, error: 'Request body too large' }, { status: 413 });
    }
    const body = await request.json();

    const { events = [] } = body ?? {};
    if (!Array.isArray(events) || events.length > 1000) {
      return NextResponse.json({ success: false, error: 'events must be an array of at most 1000 items' }, { status: 400 });
    }

    const tree = buildProcessLineageTree(events);
    const anomalies = detectAnomalousProcessLineage(tree);
    const ascii = tree.roots && tree.roots.length > 0 ? renderAsciiProcessTree(tree.roots[0]) : '';

    return NextResponse.json({
      success: true,
      tree,
      anomalies,
      ascii
    });
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}
