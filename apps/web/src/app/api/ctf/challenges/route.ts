import { NextRequest, NextResponse } from 'next/server';
import { readJsonBodyWithLimit } from '@/lib/request-body';
import { CHALLENGE_TEMPLATES, CHALLENGE_CATEGORIES } from 'vigilante_lib/engine/kctf.js';
import { AI_CTF_CATEGORY, buildAiCtfChallengeCatalog } from 'vigilante_lib/engine/redairange.js';
import { requireCtfFlagSecret } from 'vigilante_lib/engine/config.js';
import {
  DETECTION_RULE_MAX_BYTES,
  listDetectionChallenges
} from 'vigilante_lib/engine/detection.js';
import { authorizeRequest, checkPermission, resolveAuthzContext } from '@/lib/authz';
import { getTournamentEngine, persistTournamentState, type ChallengeTemplateView } from '@/lib/ctf-tournament-server';
import { publicErrorMessage } from '@/lib/envelope';

export const dynamic = 'force-dynamic';

export async function GET(req: NextRequest) {
  const denied = await authorizeRequest(req, 'ctf:read');
  if (denied) return denied;

  try {
    const { searchParams } = new URL(req.url);
    const teamId = searchParams.get('teamId') || null;

    const engine = await getTournamentEngine();
    // A ?teamId= parameter exposes that team's solved state. It may only
    // name the caller's own team (principal id) or be used by a caller
    // holding ctf:manage; anything else is another team's state.
    let team = null;
    if (teamId) {
      const candidate = engine.teams.get(teamId) || Array.from(engine.teams.values()).find(t => t.name.toLowerCase() === teamId.toLowerCase()) || null;
      const authContext = await resolveAuthzContext(req);
      const isOwnTeam = authContext.principal !== null && teamId === authContext.principal.id;
      if (candidate && !isOwnTeam) {
        const manage = await checkPermission(req, 'ctf:manage');
        if (!manage.allowed) {
          return NextResponse.json(
            { success: false, error: 'Cannot view another team\'s solved state' },
            { status: 403 }
          );
        }
      }
      team = candidate;
    }

    const combinedTemplates: ChallengeTemplateView[] = [
      ...CHALLENGE_TEMPLATES,
      ...buildAiCtfChallengeCatalog()
    ];

    const enrichedChallenges = combinedTemplates.map(c => {
      const chalState = engine.challenges.get(c.id);
      const solvesCount = chalState?.solvesCount || 0;
      const currentPoints = chalState?.currentPoints || 500;
      const firstBlood = chalState?.firstBlood || null;
      const isSolved = team ? team.solves.includes(c.id) : false;

      return {
        id: c.id,
        name: c.name,
        category: c.category,
        difficulty: c.difficulty,
        port: c.port,
        protocol: c.protocol,
        serviceType: c.serviceType,
        description: c.description,
        hintsCount: c.hints?.length || 0,
        source: c.source || 'kctf',
        owaspLlm: c.owaspLlm || undefined,
        mitreAtlas: c.mitreAtlas || undefined,
        currentPoints,
        solvesCount,
        firstBlood,
        solved: isSolved
      };
    });

    const detections = (await listDetectionChallenges()).map(detection => {
      const chalState = engine.challenges.get(detection.challengeId);
      return {
        ...detection,
        currentPoints: chalState?.currentPoints || detection.points,
        solvesCount: chalState?.solvesCount || 0,
        firstBlood: chalState?.firstBlood || null,
        solved: team ? team.solves.includes(detection.challengeId) : false
      };
    });

    return NextResponse.json({
      success: true,
      categories: [
        ...CHALLENGE_CATEGORIES,
        AI_CTF_CATEGORY,
        {
          id: 'detection',
          name: 'Detection Rules',
          icon: '🛡️',
          color: 'emerald',
          description: 'Sigma-subset rules graded against held-out synthetic telemetry'
        }
      ],
      challengesCount: enrichedChallenges.length,
      challenges: enrichedChallenges,
      detections,
      tournament: {
        id: engine.id,
        title: engine.title,
        state: engine.state,
        totalSolves: engine.solves.length,
        totalTeams: engine.teams.size
      }
    });
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}

export async function POST(req: NextRequest) {
  // Score-mutating: submission requires ctf:manage, not the read
  // permission every viewer holds.
  const denied = await authorizeRequest(req, 'ctf:manage');
  if (denied) return denied;

  try {
    const authContext = await resolveAuthzContext(req);
    const parsedBody = await readJsonBodyWithLimit(req, 64 * 1024, { allowInvalidJson: true });
    if (parsedBody.response) return parsedBody.response;
    const body = (parsedBody.body ?? {}) as Record<string, unknown>;
    const { challengeId, flag, answer, rule } = body as {
      challengeId?: string; flag?: string; answer?: unknown; rule?: unknown;
    };
    const requestedTeamId = typeof body.teamId === 'string' ? body.teamId.trim() : '';
    const requestedTeamName = typeof body.teamName === 'string' ? body.teamName.trim() : '';

    if (!challengeId) {
      return NextResponse.json(
        { success: false, error: 'challengeId is required' },
        { status: 400 }
      );
    }

    let ctfSecret: string;
    try {
      ctfSecret = requireCtfFlagSecret();
    } catch (secretErr: unknown) {
      return NextResponse.json(
        { success: false, error: publicErrorMessage(secretErr, 'CTF flag secret is not configured') },
        { status: 503 }
      );
    }

    // The submitting team is derived from the authenticated principal:
    // when the caller names no team, they submit as themselves — never
    // as a shared 'web-operative' identity, and never as another team
    // minted on the spot. (Submitting for a different team at all
    // requires ctf:manage, enforced by the authorizeRequest above, so
    // no second permission check is needed here.)
    let teamId = requestedTeamId || authContext.principal?.id || '';
    if (!teamId) {
      // No principal and no requested team: only possible with authz
      // disabled, where there is no identity to derive from.
      if (authContext.loaded.state === 'disabled') {
        teamId = 'web-operative';
      } else {
        return NextResponse.json(
          { success: false, error: 'Authentication required to submit a flag' },
          { status: 401 }
        );
      }
    }

    const engine = await getTournamentEngine();
    engine.secretKey = ctfSecret;

    // The team must already exist: an unknown teamId is never
    // auto-created (that let any caller mint teams and submit as them).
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
        { success: false, error: 'Team not found — register the team before submitting a flag' },
        { status: 404 }
      );
    }

    const challenge = engine.challenges.get(challengeId);
    let result;
    if (challenge?.kind === 'hunt-response') {
      // Response actions are scored only via server-side verification
      // (/api/ctf/hunts/response); a flag/answer here must never score one.
      return NextResponse.json(
        { success: false, error: 'Hunt response actions are verified server-side, not submitted as flags' },
        { status: 400 }
      );
    } else if (challenge?.kind === 'detection') {
      // Detection challenges accept Sigma-subset YAML, graded server-side
      // against held-out events. The response carries aggregate feedback
      // only; held-out events never leave the engine.
      if (typeof rule !== 'string' || !rule.trim()) {
        return NextResponse.json(
          { success: false, error: 'A Sigma YAML rule is required for detection challenges' },
          { status: 400 }
        );
      }
      if (Buffer.byteLength(rule, 'utf8') > DETECTION_RULE_MAX_BYTES) {
        return NextResponse.json(
          { success: false, error: `Rule exceeds the ${DETECTION_RULE_MAX_BYTES}-byte limit` },
          { status: 413 }
        );
      }
      result = engine.submitDetectionRule({
        teamId: team.id,
        challengeId,
        rule
      });
    } else if (challenge?.kind === 'hunt') {
      // Hunt findings accept answers, not flags. huntId/findingId come
      // from the engine's challenge record, never from the client body —
      // a caller cannot point a flag challenge at hunt verification or
      // vice versa.
      const huntAnswer = typeof answer === 'string' ? answer : '';
      if (!huntAnswer.trim()) {
        return NextResponse.json(
          { success: false, error: 'An answer is required for hunt findings' },
          { status: 400 }
        );
      }
      result = engine.submitHuntAnswer({
        teamId: team.id,
        huntId: challenge.huntId,
        findingId: challenge.findingId,
        answer: huntAnswer
      });
    } else {
      if (!flag) {
        return NextResponse.json(
          { success: false, error: 'Both challengeId and flag are required' },
          { status: 400 }
        );
      }
      result = engine.submitFlag({
        teamId: team.id,
        challengeId,
        flag
      });
    }

    if (result.success) {
      await persistTournamentState(engine);
    }

    return NextResponse.json({
      ...result,
      teamId: team.id,
      teamName: team.name,
      challengeId
    }, { status: result.success ? 200 : 400 });
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}
