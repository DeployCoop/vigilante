import { NextResponse } from 'next/server';
import { readJsonBodyWithLimit } from '@/lib/request-body';
import {
  WARGAME_SCENARIOS,
  runPurpleTeamSimulation,
  calculatePurpleScorecard
} from 'vigilante_lib/engine/purpleteam.js';
import { authorizeRequest } from '@/lib/authz';
import { publicErrorMessage } from '@/lib/envelope';

export const dynamic = 'force-dynamic';

export async function GET(req: Request) {
  const denied = await authorizeRequest(req, 'telemetry:read');
  if (denied) return denied;

  try {
    const scenarios = Object.entries(WARGAME_SCENARIOS).map(([key, s]) => ({
      id: key,
      name: s.name,
      adversaryGroup: s.adversaryGroup,
      targetNamespace: s.targetNamespace,
      targetWorkload: s.targetWorkload,
      stepsCount: s.steps?.length || 0,
      steps: s.steps
    }));

    return NextResponse.json({
      success: true,
      // CDE-7: scripted simulation, not observed telemetry.
      synthetic: true,
      simulated: true,
      scenarios
    });
  } catch (err: unknown) {
    return NextResponse.json(
      {
        success: false,
        error: publicErrorMessage(err),
        scenarios: []
      },
      { status: 500 }
    );
  }
}

export async function POST(request: Request) {
  const denied = await authorizeRequest(request, 'simulations:run');
  if (denied) return denied;

  try {
    const parsedBody = await readJsonBodyWithLimit(request, 64 * 1024);
    if (parsedBody.response) return parsedBody.response;
    const body = (parsedBody.body ?? {}) as Record<string, unknown>;

    const { scenarioKey = 'lateral-smb-exfil' } = body;

    const simulation = await runPurpleTeamSimulation(typeof scenarioKey === 'string' && scenarioKey ? scenarioKey : 'lateral-smb-exfil');
    const scorecard = calculatePurpleScorecard(simulation);

    return NextResponse.json({
      success: true,
      synthetic: true,
      simulated: true,
      detectionSource: 'simulated-script',
      simulation,
      scorecard
    });
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}
