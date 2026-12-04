import { NextResponse } from 'next/server';
import { authorizeRequest } from '@/lib/authz';
import { getTournamentEngine } from '@/lib/ctf-tournament-server';
import { publicErrorMessage } from '@/lib/envelope';

export const dynamic = 'force-dynamic';

export async function GET(req: Request) {
  const denied = await authorizeRequest(req, 'ctf:read');
  if (denied) return denied;

  try {
    const engine = await getTournamentEngine();
    const leaderboard = engine.getLeaderboard();
    const solveMatrix = engine.getSolveMatrix();
    const recentSolves = engine.solves.slice(-25).reverse();
    const svgChart = engine.renderScoreCurvesSvg({ width: 720, height: 260 });
    // Live mode state: the current KoTH king (team name resolved from the
    // team id, null when the hill is unclaimed) and the AD tick counter.
    // These come from the live engine, never from demo data.
    const koth = {
      currentTick: engine.kothState.currentTick,
      tickDurationSeconds: engine.kothState.tickDurationSeconds,
      hills: engine.kothState.hills.map(h => ({
        id: h.id,
        name: h.name,
        currentKing: h.currentKing,
        currentKingName: h.currentKing ? engine.teams.get(h.currentKing)?.name || null : null,
        kingSinceTick: h.kingSinceTick,
        totalReignTicks: h.totalReignTicks[h.currentKing] || 0,
        pointsPerTick: h.pointsPerTick
      }))
    };
    const ad = {
      currentTick: engine.adState.currentTick,
      tickDurationSeconds: engine.adState.tickDurationSeconds,
      services: engine.adState.services.map(s => ({ id: s.id, name: s.name, port: s.port }))
    };

    return NextResponse.json({
      success: true,
      tournament: {
        id: engine.id,
        title: engine.title,
        state: engine.state,
        activeMode: engine.activeMode,
        startTime: engine.startTime,
        totalTeams: engine.teams.size,
        totalSolves: engine.solves.length
      },
      leaderboard,
      recentSolves,
      solveMatrix,
      announcements: engine.announcements.slice(0, 5),
      koth,
      ad,
      svgChart
    });
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}
