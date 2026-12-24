import { NextRequest, NextResponse } from 'next/server';
import {
  listHunts,
  listHuntDatasetFiles,
  loadHuntManifest,
  publicHuntMetadata,
  readHuntDatasetFile
} from 'vigilante_lib/engine/hunt.js';
import { authorizeRequest } from '@/lib/authz';
import { publicErrorMessage } from '@/lib/envelope';

export const dynamic = 'force-dynamic';

/**
 * Hunt dataset route (read-only).
 *
 *   GET /api/ctf/hunts                        → list of hunts (public metadata, no answers)
 *   GET /api/ctf/hunts?huntId=<id>            → one hunt's metadata + dataset file list
 *   GET /api/ctf/hunts?huntId=<id>&file=<rel> → one dataset file's contents
 *
 * The canonical answers live in the hunt manifest, which this route can
 * never serve: readHuntDatasetFile only resolves inside the hunt's
 * dataset/ directory (the manifest lives outside it) and refuses the
 * manifest by name. A request for the manifest, or for any path escaping
 * the dataset directory, is answered 404 like any other missing file.
 *
 * Seeded IOCs: dataset contents are substituted with the event's hunt
 * seed inside hunt.js (same resolution the answer key uses), so served
 * evidence always matches the answers in force. The seed itself is
 * never part of any response.
 */
export async function GET(req: NextRequest) {
  const denied = await authorizeRequest(req, 'ctf:read');
  if (denied) return denied;

  try {
    const { searchParams } = new URL(req.url);
    const huntId = searchParams.get('huntId');
    const file = searchParams.get('file');

    if (!huntId) {
      const hunts = await listHunts();
      return NextResponse.json({ success: true, hunts });
    }

    if (!file) {
      const manifest = await loadHuntManifest(huntId);
      const files = await listHuntDatasetFiles(huntId);
      return NextResponse.json({ success: true, hunt: publicHuntMetadata(manifest), files });
    }

    const served = await readHuntDatasetFile(huntId, file);
    return NextResponse.json({
      success: true,
      huntId,
      file: served.relPath,
      contentType: served.contentType,
      content: served.content
    });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    // Missing hunts/files, escape attempts, and manifest requests are all
    // "not found" to the caller — the route never explains why a path
    // cannot be served.
    if (
      /not found/i.test(message) ||
      /escapes its base directory/i.test(message) ||
      /is not served/i.test(message)
    ) {
      return NextResponse.json({ success: false, error: 'Hunt or dataset file not found' }, { status: 404 });
    }
    if (/Invalid hunt id/i.test(message)) {
      return NextResponse.json({ success: false, error: 'Invalid hunt id' }, { status: 400 });
    }
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}
