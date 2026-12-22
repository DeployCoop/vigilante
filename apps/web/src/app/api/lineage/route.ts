import { NextResponse } from 'next/server';
import {
  buildProcessLineageTree,
  detectAnomalousProcessLineage,
  renderAsciiProcessTree
} from 'vigilante_lib/engine/lineage.js';
import { authorizeRequest } from '@/lib/authz';
import { publicErrorMessage } from '@/lib/envelope';
import { readJsonBodyWithLimit } from '@/lib/request-body';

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
      dataSource: 'none',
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
    // CDE-16: streaming byte cap (declared content-length alone is
    // bypassed by chunked bodies).
    const parsed = await readJsonBodyWithLimit(request, 1024 * 1024);
    if (parsed.response) return parsed.response;
    const body = parsed.body as Record<string, unknown>;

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
