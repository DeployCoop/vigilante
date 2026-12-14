import { NextResponse } from 'next/server';
import {
  listCarvedFiles,
  carveFilesFromPayload,
  reconstructTcpStreams,
  generateFlowLadder
} from 'vigilante_lib/engine/forensics.js';
import { authorizeRequest } from '@/lib/authz';
import { publicErrorMessage } from '@/lib/envelope';

export const dynamic = 'force-dynamic';

export async function GET(req: Request) {
  const denied = await authorizeRequest(req, 'forensics:read');
  if (denied) return denied;

  try {
    const files = await listCarvedFiles();


    // V35: no sample TCP stream presented alongside real carved files.
    const samplePackets: unknown[] = [];

    const streams = reconstructTcpStreams(samplePackets);
    const ladder = streams.length > 0 ? generateFlowLadder(streams[0]) : '';

    return NextResponse.json({
      success: true,
      synthetic: false,
      files,
      streams,
      ladder
    });
  } catch (err: unknown) {
    return NextResponse.json(
      {
        success: false,
        error: publicErrorMessage(err),
        files: []
      },
      { status: 500 }
    );
  }
}

export async function POST(request: Request) {
  const denied = await authorizeRequest(request, 'forensics:run');
  if (denied) return denied;

  try {
    const declared = Number(request.headers.get('content-length') || 0);
    if (declared > 4 * 1024 * 1024) {
      return NextResponse.json({ success: false, error: 'Request body too large' }, { status: 413 });
    }
    const body = await request.json();

    const { payload } = body ?? {};

    if (!payload || (typeof payload === 'string' && payload.length > 4 * 1024 * 1024)) {
      return NextResponse.json({ success: false, error: 'Payload data is required' }, { status: 400 });
    }

    const carved = await carveFilesFromPayload(payload);
    return NextResponse.json({
      success: true,
      carved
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
