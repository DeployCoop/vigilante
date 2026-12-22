import { NextRequest, NextResponse } from 'next/server';
import { getSocraticHintTier, parseCrashContext } from 'vigilante_lib/engine/llm.js';
import { authorizeRequest, createAttemptLimiter } from '@/lib/authz';
import { publicErrorMessage } from '@/lib/envelope';
import { readJsonBodyWithLimit, isSafeId } from '@/lib/request-body';

export const dynamic = 'force-dynamic';

// CDE-16: hint requests spend LLM provider budget. Bound the inputs and
// rate-limit per client (shared 'direct' bucket unless trust-proxy is on,
// see getClientAddress). 20 hint/crash calls per 10 minutes.
const mentorLimiter = createAttemptLimiter(20, 10 * 60 * 1000);
const MAX_QUERY_CHARS = 4000;
const MAX_CRASH_LOG_CHARS = 65536;

export async function POST(req: NextRequest) {
  const denied = await authorizeRequest(req, 'ctf:read');
  if (denied) return denied;

  try {
    const parsed = await readJsonBodyWithLimit(req, 256 * 1024);
    if (parsed.response) return parsed.response;
    const body = (parsed.body ?? {}) as Record<string, unknown>;
    const { action, tier = 1, userQuery, crashLog, challengeId, provider } = body as {
      action?: unknown;
      tier?: unknown;
      userQuery?: unknown;
      crashLog?: unknown;
      challengeId?: unknown;
      provider?: unknown;
    };

    if (mentorLimiter.remaining(req) <= 0) {
      return NextResponse.json(
        { success: false, error: 'Mentor rate limit exceeded; try again later' },
        { status: 429 }
      );
    }
    mentorLimiter.recordFailure(req);

    if (action === 'crash') {
      if (typeof crashLog !== 'string' || !crashLog || crashLog.length > MAX_CRASH_LOG_CHARS) {
        return NextResponse.json({ success: false, error: 'crashLog is required for crash analysis' }, { status: 400 });
      }
      if (challengeId !== undefined && !isSafeId(challengeId)) {
        return NextResponse.json({ success: false, error: 'Invalid challengeId' }, { status: 400 });
      }
      const diagnosis = parseCrashContext({
        crashLog,
        challenge: challengeId ? { id: challengeId as string, name: challengeId as string } : null
      });
      return NextResponse.json({ success: true, diagnosis });
    }

    // CDE-17: the hint path triggers a paid LLM provider call, so it
    // requires ctf:manage, not the viewer-held ctf:read. Crash parsing
    // above is local compute and stays ctf:read.
    const manageDenied = await authorizeRequest(req, 'ctf:manage');
    if (manageDenied) return manageDenied;

    if (userQuery !== undefined && (typeof userQuery !== 'string' || userQuery.length > MAX_QUERY_CHARS)) {
      return NextResponse.json({ success: false, error: 'userQuery too large' }, { status: 400 });
    }
    if (provider !== undefined && (typeof provider !== 'string' || provider.length > 64)) {
      return NextResponse.json({ success: false, error: 'Invalid provider' }, { status: 400 });
    }
    const tierNum = Number(tier);
    if (!Number.isInteger(tierNum) || tierNum < 1 || tierNum > 3) {
      return NextResponse.json({ success: false, error: 'tier must be 1, 2, or 3' }, { status: 400 });
    }

    // The analyst page's provider select forwards here; the engine
    // validates against SUPPORTED_PROVIDERS.
    const hint = await getSocraticHintTier({
      tier: tierNum,
      userQuery: (userQuery as string) || 'How do I analyze this vulnerability?',
      provider: provider as string | undefined
    });

    return NextResponse.json({
      success: true,
      hint
    });
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}
