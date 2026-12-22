import { NextResponse } from 'next/server';
import {
  listHostDossiers,
  getHostDossier,
  buildHostDossier
} from 'vigilante_lib/engine/dossier.js';
import { listPcapRecordings, replayPcap } from 'vigilante_lib/engine/traffic.js';
import { listBloodhoundIngests } from 'vigilante_lib/engine/bloodhound.js';
import { generateMitreCoverageMatrix } from 'vigilante_lib/engine/mitre.js';
import { authorizeRequest } from '@/lib/authz';
import { publicErrorMessage } from '@/lib/envelope';
import { readJsonBodyWithLimit } from '@/lib/request-body';

export const dynamic = 'force-dynamic';

export async function GET(request: Request) {
  // CDE-17: dossiers are raw evidence (may include secrets) — scans:run,
  // matching the audit route precedent (V36), not viewer-held scans:read.
  const denied = await authorizeRequest(request, 'scans:run');
  if (denied) return denied;

  try {
    const { searchParams } = new URL(request.url);

    const target = searchParams.get('target');
    if (target && (target.length > 253 || /[\s/\\]/.test(target))) {
      return NextResponse.json({ success: false, error: 'Invalid target' }, { status: 400 });
    }

    if (target) {
      const dossier = await getHostDossier(target);
      return NextResponse.json({ success: true, dossier });
    }

    // V45: GET must not build/write a dossier as a side effect, and
    // sub-source failures surface as partial:true instead of empty
    // success. Building is POST (scans:run) only.
    const errors: string[] = [];
    let hostList: unknown[] = [];
    try {
      const listed = await listHostDossiers();
      hostList = listed;
      if ((listed as { partial?: boolean }).partial) errors.push('dossiers');
    } catch {
      errors.push('dossiers');
    }

    const trafficPcaps = await listPcapRecordings().catch(() => { errors.push('traffic'); return []; });
    const bhIngests = await listBloodhoundIngests().catch(() => { errors.push('bloodhound'); return []; });
    const mitreMatrix = await generateMitreCoverageMatrix().catch(() => { errors.push('mitre'); return null; });

    return NextResponse.json({
      success: true,
      partial: errors.length > 0,
      ...(errors.length > 0 ? { errors } : {}),
      dossiers: hostList,
      trafficPcaps,
      bhIngests,
      mitreMatrix
    });
  } catch (err: unknown) {
    return NextResponse.json(
      {
        success: false,
        error: publicErrorMessage(err),
        dossiers: []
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
    const body = parsed.body as Record<string, unknown>;

    const { action = 'build', target = '127.0.0.1', pcapFile } = body ?? {};
    if (action !== 'build' && action !== 'replay') {
      return NextResponse.json({ success: false, error: 'Unknown action' }, { status: 400 });
    }
    if (typeof target !== 'string' || target.length === 0 || target.length > 253 || /[\s/\\]/.test(target)) {
      return NextResponse.json({ success: false, error: 'Invalid target' }, { status: 400 });
    }
    if (pcapFile !== undefined && (typeof pcapFile !== 'string' || pcapFile.length > 1024)) {
      return NextResponse.json({ success: false, error: 'Invalid pcapFile' }, { status: 400 });
    }

    if (action === 'replay' && pcapFile) {
      const replayResult = await replayPcap(pcapFile as string);
      return NextResponse.json({ success: true, replayResult });
    }

    const dossier = await buildHostDossier(target as string);
    return NextResponse.json({
      success: true,
      dossier
    });
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}
