import { NextRequest, NextResponse } from 'next/server';
import {
  listRedAiRangeScenarios,
  generateScenarioComposeYaml,
  validateStackComposeYaml,
  evaluateAiAttackTelemetry
} from 'vigilante_lib/engine/redairange.js';
import { authorizeRequest } from '@/lib/authz';
import { publicErrorMessage } from '@/lib/envelope';
import { readJsonBodyWithLimit, isSafeId, clampCount } from '@/lib/request-body';

export const dynamic = 'force-dynamic';

export async function GET(req: NextRequest) {
  const denied = await authorizeRequest(req, 'ctf:read');
  if (denied) return denied;

  try {
    const { searchParams } = new URL(req.url);
    const kind = searchParams.get('kind');
    const difficulty = searchParams.get('difficulty');
    const search = searchParams.get('search');

    const scenarios = listRedAiRangeScenarios({ kind, difficulty, search }).map((s) => ({
      ...s,
      telemetry: evaluateAiAttackTelemetry(s.id)
    }));

    return NextResponse.json({
      success: true,
      count: scenarios.length,
      scenarios
    });
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}

export async function POST(req: NextRequest) {
  const denied = await authorizeRequest(req, 'ctf:manage');
  if (denied) return denied;

  try {
    const parsed = await readJsonBodyWithLimit(req, 512 * 1024, { allowInvalidJson: true });
    if (parsed.response) return parsed.response;
    const body = (parsed.body ?? {}) as Record<string, unknown>;
    const action = body.action || 'validate';

    if (action === 'generate') {
      if (!isSafeId(body.scenarioId)) {
        return NextResponse.json({ success: false, error: 'scenarioId is required' }, { status: 400 });
      }
      const composeYaml = generateScenarioComposeYaml(body.scenarioId, {
        port: body.port ? clampCount(body.port, 0, 1, 65535) : null
      });
      const validation = validateStackComposeYaml(composeYaml);
      return NextResponse.json({
        success: true,
        scenarioId: body.scenarioId,
        composeYaml,
        validation
      });
    }

    if (action === 'telemetry') {
      if (!isSafeId(body.scenarioId)) {
        return NextResponse.json({ success: false, error: 'scenarioId is required' }, { status: 400 });
      }
      const telemetry = evaluateAiAttackTelemetry(body.scenarioId);
      return NextResponse.json({ success: true, telemetry });
    }

    if (body.rawYaml !== undefined && typeof body.rawYaml !== 'string') {
      return NextResponse.json({ success: false, error: 'rawYaml must be a string' }, { status: 400 });
    }
    const validation = validateStackComposeYaml(body.rawYaml || '');
    // CDE-18: success placed last; validation fields cannot override it.
    return NextResponse.json({
      ...validation,
      success: true
    });
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err, 'Invalid scenario input') }, { status: 400 });
  }
}
