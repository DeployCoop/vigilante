import { NextRequest, NextResponse } from 'next/server';
import { listSavedXmlScans, readXmlScan, parseNmapXml } from 'vigilante_lib/engine/nmap-xml.js';
import { saveEvidenceFile } from 'vigilante_lib/engine/evidence.js';
import { authorizeRequest } from '@/lib/authz';
import { publicErrorMessage } from '@/lib/envelope';
import { readJsonBodyWithLimit } from '@/lib/request-body';

export const dynamic = 'force-dynamic';

export async function GET(req: NextRequest) {
  const denied = await authorizeRequest(req, 'scans:read');
  if (denied) return denied;

  try {
    const { searchParams } = new URL(req.url);
    const id = searchParams.get('id');

    const scans = await listSavedXmlScans();

    if (id) {
      const target = scans.find(s => s.id === id || s.filename === id || s.filePath === id);
      if (target) {
        const fullScan = await readXmlScan(target.filePath);
        return NextResponse.json({ success: true, scan: fullScan });
      }
      return NextResponse.json({ success: false, error: 'Scan not found' }, { status: 404 });
    }

    return NextResponse.json({
      success: true,
      scansCount: scans.length,
      scans
    });
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}

export async function POST(req: NextRequest) {
  const denied = await authorizeRequest(req, 'scans:run');
  if (denied) return denied;

  try {
    // CDE-16: streaming cap — xmlContent was unbounded.
    const parsed = await readJsonBodyWithLimit(req, 8 * 1024 * 1024);
    if (parsed.response) return parsed.response;
    const body = (parsed.body ?? {}) as Record<string, unknown>;

    const xmlContent = body.xmlContent;
    const target = typeof body.target === 'string' && body.target ? body.target : 'uploaded_scan';

    if (typeof xmlContent !== 'string' || !xmlContent) {
      return NextResponse.json({ success: false, error: 'xmlContent is required' }, { status: 400 });
    }
    // target becomes an evidence path component: no separators/traversal.
    if (target.length > 253 || /[\s/\\]/.test(target) || target.includes('..')) {
      return NextResponse.json({ success: false, error: 'Invalid target' }, { status: 400 });
    }

    const parsed = parseNmapXml(xmlContent);
    const filename = `scan-${Date.now()}.xml`;
    await saveEvidenceFile(target, 'scanner', filename, xmlContent);

    return NextResponse.json({
      success: true,
      scan: parsed,
      filename
    });
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}
