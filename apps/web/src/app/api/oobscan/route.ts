import { NextResponse } from 'next/server';
import {
  listSavedOobScans,
  runOobScan,
  deleteSavedOobScan,
  checkOobscanInstalled,
  detectOobTargets,
  OOB_SCAN_PROFILES
} from 'vigilante_lib/engine/oobscan.js';
import { loadConfig } from 'vigilante_lib/engine/config.js';
import { authorizeRequest } from '@/lib/authz';
import { publicErrorMessage } from '@/lib/envelope';
import { readJsonBodyWithLimit, isSafeId } from '@/lib/request-body';

export const dynamic = 'force-dynamic';

export async function GET(request: Request) {
  const denied = await authorizeRequest(request, 'scans:read');
  if (denied) return denied;

  try {
    const config = loadConfig();
    const domain = config.defaults?.domain || 'vigilante.local';
    const ip = config.defaults?.ip || '127.0.0.1';

    const oobscanInfo = await checkOobscanInstalled();
    const targets = detectOobTargets({ ip, domain });
    const scans = (await listSavedOobScans().catch(() =>
      Object.assign([], { skipped: [], totalFiles: 0, truncated: false })
    )) as unknown[] & { skipped?: unknown[]; totalFiles?: number; truncated?: boolean };

    return NextResponse.json({
      success: true,
      oobscanInfo,
      targets,
      profiles: OOB_SCAN_PROFILES.map((p) => ({
        id: p.id,
        name: p.name,
        description: p.description
      })),
      scans,
      // Listing metadata is attached to the array by the engine and
      // would be dropped by JSON serialization; surface it explicitly.
      skipped: scans.skipped ?? [],
      totalFiles: scans.totalFiles ?? scans.length,
      truncated: !!scans.truncated
    });
  } catch (err: unknown) {
    return NextResponse.json(
      {
        success: false,
        error: publicErrorMessage(err),
        profiles: [],
        scans: []
      },
      { status: 500 }
    );
  }
}

export async function POST(request: Request) {
  const denied = await authorizeRequest(request, 'scans:run');
  if (denied) return denied;

  try {
    const parsed = await readJsonBodyWithLimit(request, 65536);
    if (parsed.response) return parsed.response;
    const body = (parsed.body ?? {}) as Record<string, unknown>;
    const { target = '127.0.0.1', profile = 'standard' } = body as { target?: unknown; profile?: unknown };

    // CDE-16: target/profile reach the scanner; profile must be a known
    // profile id, target a bounded host/IP/CIDR with no shell/flag chars.
    if (typeof target !== 'string' || target.length > 253 || !/^[A-Za-z0-9._:\/-]+$/.test(target) || target.startsWith('-')) {
      return NextResponse.json({ success: false, error: 'Invalid target' }, { status: 400 });
    }
    const knownProfiles = OOB_SCAN_PROFILES.map((p) => p.id);
    if (typeof profile !== 'string' || !knownProfiles.includes(profile)) {
      return NextResponse.json({ success: false, error: 'Unknown profile' }, { status: 400 });
    }

    const res = await runOobScan({
      target: target as string,
      profile: profile as string
    });

    return NextResponse.json({
      success: true,
      result: res
    });
  } catch (err: unknown) {
    return NextResponse.json(
      {
        success: false,
        error: publicErrorMessage(err)
      },
      { status: 500 }
    );
  }
}

export async function DELETE(request: Request) {
  const denied = await authorizeRequest(request, 'scans:run');
  if (denied) return denied;

  try {
    const { searchParams } = new URL(request.url);

    const scanId = searchParams.get('scanId');

    if (!isSafeId(scanId)) {
      return NextResponse.json({ success: false, error: 'scanId is required' }, { status: 400 });
    }

    await deleteSavedOobScan(scanId);
    return NextResponse.json({ success: true, deleted: scanId });
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}
