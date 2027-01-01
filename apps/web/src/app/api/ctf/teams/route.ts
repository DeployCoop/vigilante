import { NextRequest, NextResponse } from 'next/server';
import { readJsonBodyWithLimit } from '@/lib/request-body';
import { authorizeRequest } from '@/lib/authz';
import { getTournamentEngine, persistTournamentState } from '@/lib/ctf-tournament-server';
import { errorMessage, publicErrorMessage } from '@/lib/envelope';

export const dynamic = 'force-dynamic';

/**
 * Operator team registration.
 *
 * registerTeam() had no production caller: the scoreboard honestly
 * showed zero teams and flag submission 404'd for every team that had
 * not been seeded by hand. This route is the operator path — gated by
 * ctf:manage (the same permission flag submission requires), persisted
 * through the shared tournament-state writer so registration survives
 * restart and the scoreboard/submit paths see the team immediately.
 *
 * The team token is returned exactly once, in the POST response. It is
 * never persisted (exportState strips it), never listed, and cannot be
 * re-issued by any later request — the operator hands it to the team
 * at registration time.
 */

interface TeamRecord {
  id: string;
  name: string;
  email?: string | null;
  members?: string[];
  score?: number;
  jeopardyScore?: number;
  adAttackScore?: number;
  adDefenseScore?: number;
  adSlaScore?: number;
  kothScore?: number;
  solves?: string[];
  registeredAt?: string;
  token?: string;
}

function publicTeam(team: TeamRecord) {
  return {
    id: team.id,
    name: team.name,
    email: team.email ?? null,
    members: team.members ?? [],
    score: team.score ?? 0,
    jeopardyScore: team.jeopardyScore ?? 0,
    adAttackScore: team.adAttackScore ?? 0,
    adDefenseScore: team.adDefenseScore ?? 0,
    adSlaScore: team.adSlaScore ?? 0,
    kothScore: team.kothScore ?? 0,
    solvesCount: team.solves?.length ?? 0,
    registeredAt: team.registeredAt ?? null
  };
}

export async function GET(req: NextRequest) {
  // Operator list: includes contact emails and member names, so it
  // takes ctf:manage, not the ctf:read every viewer holds. Tokens are
  // never included — they exist only in the registration response.
  const denied = await authorizeRequest(req, 'ctf:manage');
  if (denied) return denied;

  try {
    const engine = await getTournamentEngine();
    const teams = Array.from(engine.teams.values() as Iterable<TeamRecord>)
      .map(publicTeam)
      .sort((a, b) => b.score - a.score || a.name.localeCompare(b.name));
    return NextResponse.json({ success: true, teamsCount: teams.length, teams });
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}

export async function POST(req: NextRequest) {
  const denied = await authorizeRequest(req, 'ctf:manage');
  if (denied) return denied;

  try {
    const parsedBody = await readJsonBodyWithLimit(req, 64 * 1024, { allowInvalidJson: true });
    if (parsedBody.response) return parsedBody.response;
    const body = (parsedBody.body && Object.keys(parsedBody.body as object).length ? parsedBody.body : null) as Record<string, unknown> | null;
    if (!body || typeof body !== 'object') {
      return NextResponse.json({ success: false, error: 'JSON body with a team name is required' }, { status: 400 });
    }
    const { name, email, members } = body as { name?: unknown; email?: unknown; members?: unknown };

    const engine = await getTournamentEngine();
    let team: TeamRecord;
    try {
      team = engine.registerTeam({
        name: typeof name === 'string' ? name : '',
        email: typeof email === 'string' ? email : null,
        // Non-array members pass through so registerTeam rejects them
        // with TEAM_INVALID instead of the route silently dropping them.
        members: (members === undefined ? [] : members) as string[]
      }) as TeamRecord;
    } catch (err: unknown) {
      const code = (err as { code?: string })?.code;
      const status = code === 'TEAM_EXISTS' ? 409 : code === 'TEAM_INVALID' ? 400 : 500;
      // 4xx validation messages are written for the caller (they carry
      // only operator-supplied input); 5xx stays masked.
      return NextResponse.json(
        { success: false, error: status === 500 ? publicErrorMessage(err, 'Team registration failed') : errorMessage(err) },
        { status }
      );
    }

    const persisted = await persistTournamentState(engine);
    if (!persisted) {
      // Registration that does not survive restart is a lie to the
      // operator: roll the in-memory team back and fail loudly rather
      // than handing out a token for a team that will vanish.
      engine.teams.delete(team.id);
      return NextResponse.json(
        { success: false, error: 'Team could not be persisted; registration rolled back' },
        { status: 500 }
      );
    }

    return NextResponse.json(
      {
        success: true,
        team: publicTeam(team),
        // Shown once. Not stored anywhere retrievable after this response.
        token: team.token
      },
      { status: 201, headers: { 'Cache-Control': 'no-store' } }
    );
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}
