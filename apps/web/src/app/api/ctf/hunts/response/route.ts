import { NextRequest, NextResponse } from 'next/server';
import { readJsonBodyWithLimit } from '@/lib/request-body';
import { getHuntResponseStatus, verifyResponseAction } from 'vigilante_lib/engine/hunt-response.js';
import { authorizeRequest, resolveAuthzContext } from '@/lib/authz';
import { getTournamentEngine, persistTournamentState } from '@/lib/ctf-tournament-server';
import { publicErrorMessage } from '@/lib/envelope';

export const dynamic = 'force-dynamic';

/**
 * Hunt response phase (live containment actions).
 *
 *   GET  /api/ctf/hunts/response?huntId=<id>[&teamId=<id>]
 *        → declared actions with current verification outcomes
 *          (ctf:read; targets/answers/seed never included)
 *   POST /api/ctf/hunts/response { huntId, actionId, teamId?/teamName? }
 *        → verify the action against real state and, when VERIFIED or
 *          operator-ATTESTED, score it (ctf:manage, the same permission
 *          flag/answer submission requires)
 *
 * Outcomes are honest: VERIFIED means containment records or cluster
 * state prove the action; ATTESTED means an operator declared it in
 * the on-disk response state file (dataset-only events) — attested is
 * not verified and the response says so; NOT_DONE and UNKNOWN score
 * nothing and are returned as 200 state, not errors. There is no API
 * to write attestations: the state file is operator-written on disk,
 * so ctf:manage alone cannot mint response solves.
 */

interface ResponseVerification {
  outcome: string;
  basis: string | null;
  detail: string;
  points: number;
}

interface ResponseScoringEngine {
  submitHuntResponse?: (args: {
    teamId: string;
    huntId: string;
    actionId: string;
    verification: ResponseVerification;
  }) => { success: boolean; reason?: string; [key: string]: unknown };
}

/**
 * Live cluster check config, operator-set via env only (never
 * client-supplied: the namespace is where the operator deployed the
 * rogue workload). Unset = cluster check unreachable, records and
 * attestation still work — the pre-wiring behaviour.
 *   VIGILANTE_HUNT_CLUSTER_NAME, VIGILANTE_HUNT_CLUSTER_PROVIDER
 *   (k3s|k3d), VIGILANTE_HUNT_NAMESPACE (default 'default')
 */
function responseContext() {
  const clusterName = process.env.VIGILANTE_HUNT_CLUSTER_NAME;
  const provider = process.env.VIGILANTE_HUNT_CLUSTER_PROVIDER;
  if (!clusterName || (provider !== 'k3s' && provider !== 'k3d')) return {};
  return {
    cluster: {
      clusterName,
      provider,
      namespace: process.env.VIGILANTE_HUNT_NAMESPACE || 'default'
    }
  };
}

export async function GET(req: NextRequest) {
  const denied = await authorizeRequest(req, 'ctf:read');
  if (denied) return denied;

  try {
    const { searchParams } = new URL(req.url);
    const huntId = searchParams.get('huntId');
    if (!huntId) {
      return NextResponse.json({ success: false, error: 'huntId is required' }, { status: 400 });
    }
    const teamId = searchParams.get('teamId') || null;
    const status = await getHuntResponseStatus({ huntId, teamId, context: responseContext() });
    return NextResponse.json({ success: true, ...status });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    if (/not found/i.test(message) || /no response action/i.test(message)) {
      return NextResponse.json({ success: false, error: 'Hunt or response action not found' }, { status: 404 });
    }
    if (/Invalid hunt id/i.test(message)) {
      return NextResponse.json({ success: false, error: 'Invalid hunt id' }, { status: 400 });
    }
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}

export async function POST(req: NextRequest) {
  // Score-mutating: same gate as flag/answer submission.
  const denied = await authorizeRequest(req, 'ctf:manage');
  if (denied) return denied;

  try {
    const authContext = await resolveAuthzContext(req);
    const parsedBody = await readJsonBodyWithLimit(req, 64 * 1024, { allowInvalidJson: true });
    if (parsedBody.response) return parsedBody.response;
    const body = (parsedBody.body ?? {}) as Record<string, unknown>;
    const huntId = typeof body.huntId === 'string' ? body.huntId.trim() : '';
    const actionId = typeof body.actionId === 'string' ? body.actionId.trim() : '';
    const requestedTeamId = typeof body.teamId === 'string' ? body.teamId.trim() : '';
    const requestedTeamName = typeof body.teamName === 'string' ? body.teamName.trim() : '';

    if (!huntId || !actionId) {
      return NextResponse.json(
        { success: false, error: 'huntId and actionId are required' },
        { status: 400 }
      );
    }

    // Team resolution mirrors the challenges POST: submit as the
    // authenticated principal unless a team is named; never mint one.
    let teamId = requestedTeamId || authContext.principal?.id || '';
    if (!teamId) {
      if (authContext.loaded.state === 'disabled') {
        teamId = 'web-operative';
      } else {
        return NextResponse.json(
          { success: false, error: 'Authentication required to submit a response action' },
          { status: 401 }
        );
      }
    }

    const engine = await getTournamentEngine();
    let team = engine.teams.get(teamId);
    if (!team) {
      const nameKey = (requestedTeamName || teamId).toLowerCase();
      for (const t of engine.teams.values()) {
        if (t.name.toLowerCase() === nameKey) {
          team = t;
          break;
        }
      }
    }
    if (!team) {
      return NextResponse.json(
        { success: false, error: 'Team not found — register the team before submitting a response action' },
        { status: 404 }
      );
    }

    // Verification is server-side only: the client names the action,
    // never the state. Seeded targets are compared inside the engine
    // and never returned.
    const verification = await verifyResponseAction({ huntId, actionId, teamId: team.id, context: responseContext() });

    if (verification.outcome !== 'VERIFIED' && verification.outcome !== 'ATTESTED') {
      // Honest state, not an error: nothing scored.
      return NextResponse.json({ success: true, scored: false, verification });
    }

    const scoring = engine as unknown as ResponseScoringEngine;
    if (typeof scoring.submitHuntResponse !== 'function') {
      return NextResponse.json(
        {
          success: false,
          error: 'Response-phase scoring is not wired into the tournament engine yet',
          verification
        },
        { status: 501 }
      );
    }

    const result = scoring.submitHuntResponse({
      teamId: team.id,
      huntId,
      actionId,
      verification
    });
    if (result.success) {
      await persistTournamentState(engine);
    }
    return NextResponse.json({ success: result.success, scored: result.success, verification, result });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    if (/not found/i.test(message) || /no response action/i.test(message)) {
      return NextResponse.json({ success: false, error: 'Hunt or response action not found' }, { status: 404 });
    }
    if (/Invalid hunt id/i.test(message)) {
      return NextResponse.json({ success: false, error: 'Invalid hunt id' }, { status: 400 });
    }
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}
