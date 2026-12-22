import { NextRequest, NextResponse } from 'next/server';
import { buildCompositeAttackGraph, calculateBlastRadius, findShortestAttackPath } from 'vigilante_lib/engine/attackgraph.js';
import { authorizeRequest } from '@/lib/authz';
import { publicErrorMessage } from '@/lib/envelope';

export const dynamic = 'force-dynamic';

export async function GET(req: NextRequest) {
  const denied = await authorizeRequest(req, 'telemetry:read');
  if (denied) return denied;

  try {
    const { searchParams } = new URL(req.url);

    const targetNode = searchParams.get('target') || 'sa-cluster-admin';

    const graph = buildCompositeAttackGraph();
    const blast = calculateBlastRadius(targetNode, graph);
    const shortestPath = findShortestAttackPath('ext-attacker', 'sa-cluster-admin', graph);

    return NextResponse.json({
      success: true,
      // CDE-7: no real telemetry is fed in here, so this is the
      // invented default graph — flag it at the top level too.
      synthetic: graph.synthetic === true,
      dataSource: graph.dataSource ?? null,
      graph,
      blast,
      shortestPath
    });
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}
