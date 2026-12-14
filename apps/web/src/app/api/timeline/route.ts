import { NextResponse } from 'next/server';
import {
  buildCausalTimeline,
  identifyRootCause,
  calculateDwellTime,
  renderAsciiTimeline
} from 'vigilante_lib/engine/timeline.js';
import { authorizeRequest } from '@/lib/authz';
import { publicErrorMessage } from '@/lib/envelope';

export const dynamic = 'force-dynamic';

export async function GET(req: Request) {
  const denied = await authorizeRequest(req, 'telemetry:read');
  if (denied) return denied;

  try {
    // V35: no fabricated intrusion. There is no live event source wired
    // to this GET, so return the honest empty timeline (POST builds one
    // from caller-supplied events). synthetic:false — nothing here is
    // sample data presented as an incident.
    const defaultEvents: unknown[] = [];

    const dag = buildCausalTimeline(defaultEvents);
    const rootCause = identifyRootCause(dag);
    const dwell = calculateDwellTime(dag);
    const ascii = renderAsciiTimeline(dag);

    // Serialization helper for DAG since Map isn't directly JSON serializable
    return NextResponse.json({
      success: true,
      synthetic: false,
      nodes: dag.nodes,
      edges: dag.edges,
      stats: dag.stats,
      rootCause,
      dwell,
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

    const dag = buildCausalTimeline(events);
    const rootCause = identifyRootCause(dag);
    const dwell = calculateDwellTime(dag);
    const ascii = renderAsciiTimeline(dag);

    return NextResponse.json({
      success: true,
      nodes: dag.nodes,
      edges: dag.edges,
      stats: dag.stats,
      rootCause,
      dwell,
      ascii
    });
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}
