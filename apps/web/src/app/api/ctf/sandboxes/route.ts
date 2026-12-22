import { NextRequest, NextResponse } from 'next/server';
import {
  spawnEphemeralSandbox,
  listActiveSandboxes,
  terminateSandbox,
  redactSandboxRecord,
  extendSandboxTtl,
  reapExpiredSandboxes
} from 'vigilante_lib/engine/kctf.js';
import { authorizeRequest } from '@/lib/authz';
import { publicErrorMessage } from '@/lib/envelope';
import { readJsonBodyWithLimit, clampCount, isSafeId } from '@/lib/request-body';

export const dynamic = 'force-dynamic';

export async function GET(req: NextRequest) {
  const denied = await authorizeRequest(req, 'ctf:read');
  if (denied) return denied;

  try {
    const { searchParams } = new URL(req.url);
    const teamId = searchParams.get('teamId') || null;
    const sandboxes = await listActiveSandboxes({ teamId });
    return NextResponse.json({
      success: true,
      count: sandboxes.length,
      sandboxes
    });
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}

export async function POST(req: NextRequest) {
  const denied = await authorizeRequest(req, 'ctf:manage');
  if (denied) return denied;

  try {
    const parsed = await readJsonBodyWithLimit(req, 65536);
    if (parsed.response) return parsed.response;
    const body = (parsed.body ?? {}) as Record<string, unknown>;
    const { challengeId, teamId = 'web-team' } = body as { challengeId?: unknown; teamId?: unknown };
    const ttlMinutes = clampCount(body.ttlMinutes, 30, 1, 480);
    const mock = body.mock !== undefined ? Boolean(body.mock) : false;

    if (!isSafeId(challengeId)) {
      return NextResponse.json({ success: false, error: 'challengeId is required' }, { status: 400 });
    }
    if (!isSafeId(teamId)) {
      return NextResponse.json({ success: false, error: 'Invalid teamId' }, { status: 400 });
    }

    let sbx;
    let degraded = false;
    try {
      sbx = await spawnEphemeralSandbox({
        challengeId: challengeId as string,
        teamId: teamId as string,
        ttlMinutes,
        mock
      });
    } catch (err: unknown) {
      if (!mock && err instanceof Error && err.message.includes('Kubernetes apply failed')) {
        // CDE-15: real provisioning failed — a mock sandbox must never be
        // reported as a successful real spawn. Surface mock/degraded/
        // synthetic at the top level (the record itself carries none).
        degraded = true;
        sbx = await spawnEphemeralSandbox({
          challengeId: challengeId as string,
          teamId: teamId as string,
          ttlMinutes,
          mock: true
        });
      } else {
        throw err;
      }
    }

    const isMock = mock || degraded;
    return NextResponse.json({
      success: true,
      mock: isMock,
      synthetic: isMock,
      degraded,
      // Never expose the flag or the flag-bearing manifest over the API.
      sandbox: redactSandboxRecord(sbx)
    });
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}

export async function PATCH(req: NextRequest) {
  const denied = await authorizeRequest(req, 'ctf:manage');
  if (denied) return denied;

  try {
    const parsed = await readJsonBodyWithLimit(req, 65536);
    if (parsed.response) return parsed.response;
    const body = (parsed.body ?? {}) as Record<string, unknown>;
    const { action, sandboxId } = body as { action?: unknown; sandboxId?: unknown };
    const additionalMinutes = clampCount(body.additionalMinutes, 15, 1, 480);
    const mock = body.mock !== undefined ? Boolean(body.mock) : false;

    if (action === 'extend') {
      if (!sandboxId) {
        return NextResponse.json({ success: false, error: 'sandboxId is required to extend TTL' }, { status: 400 });
      }
      const result = await extendSandboxTtl({ sandboxId: sandboxId as string, additionalMinutes });
      // CDE-18: engine fields must not override success.
      return NextResponse.json({ ...result, success: true });
    }

    if (action === 'reap') {
      const reaped = await reapExpiredSandboxes({ mock });
      return NextResponse.json({ success: true, count: reaped.length, reaped });
    }

    return NextResponse.json({ success: false, error: `Unknown action '${action}'` }, { status: 400 });
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}

export async function DELETE(req: NextRequest) {
  const denied = await authorizeRequest(req, 'ctf:manage');
  if (denied) return denied;

  try {
    const { searchParams } = new URL(req.url);
    const sandboxId = searchParams.get('sandboxId');
    const mock = searchParams.get('mock') === 'true';

    if (!isSafeId(sandboxId)) {
      return NextResponse.json({ success: false, error: 'sandboxId is required' }, { status: 400 });
    }

    const res = await terminateSandbox({ sandboxId, mock });
    return NextResponse.json(res);
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}
