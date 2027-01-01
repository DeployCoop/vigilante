import { NextRequest, NextResponse } from 'next/server';
import { readJsonBodyWithLimit } from '@/lib/request-body';
import { simulateFalcoEvent, evaluateFalcoSoarAction } from 'vigilante_lib/engine/falco.js';
import { authorizeRequest } from '@/lib/authz';
import { publicErrorMessage } from '@/lib/envelope';

export const dynamic = 'force-dynamic';

export async function POST(req: NextRequest) {
  const denied = await authorizeRequest(req, 'simulations:run');
  if (denied) return denied;

  try {
    const parsedBody = await readJsonBodyWithLimit(req, 64 * 1024, { allowInvalidJson: true });
    if (parsedBody.response) return parsedBody.response;
    const body = (parsedBody.body ?? {}) as Record<string, unknown>;

    const scenario = typeof body.scenario === 'string' && body.scenario ? body.scenario : 'shell-spawn';
    const overrides = (body.overrides && typeof body.overrides === 'object' ? body.overrides : {}) as Record<string, unknown>;

    const event = simulateFalcoEvent(scenario, overrides);
    const soarAction = evaluateFalcoSoarAction(event);

    return NextResponse.json({
      success: true,
      // Rule 4: simulated event + scripted SOAR verdict, marked like
      // every other simulation route (purpleteam/threatsim/deception).
      synthetic: true,
      simulated: true,
      event,
      soarAction
    });
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}
