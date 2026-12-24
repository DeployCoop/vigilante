import { NextRequest, NextResponse } from 'next/server';
import { listSavedXmlScans, readXmlScan, generateTopology, geocodeIp } from 'vigilante_lib/engine/nmap-xml.js';
import { authorizeRequest } from '@/lib/authz';
import { publicErrorMessage } from '@/lib/envelope';

export const dynamic = 'force-dynamic';

export async function GET(req: NextRequest) {
  const denied = await authorizeRequest(req, 'scans:read');
  if (denied) return denied;

  try {
    const { searchParams } = new URL(req.url);

    const scanId = searchParams.get('scanId');
    const layout = (searchParams.get('layout') as 'force2d' | 'radial' | 'tree') || 'force2d';

    if (layout !== 'force2d' && layout !== 'radial' && layout !== 'tree') {
      return NextResponse.json({ success: false, error: 'Invalid layout' }, { status: 400 });
    }
    if (scanId && scanId.length > 512) {
      return NextResponse.json({ success: false, error: 'Invalid scanId' }, { status: 400 });
    }

    const scans = await listSavedXmlScans();
    let targetScan = null;

    if (scanId) {
      const match = scans.find(s => s.id === scanId || s.filename === scanId || s.filePath === scanId);
      if (!match) {
        // CDE-11: never silently substitute another scan (or a fabricated
        // one) for the scan the caller asked for.
        return NextResponse.json({ success: false, error: 'Scan not found' }, { status: 404 });
      }
      targetScan = await readXmlScan(match.filePath);
    } else if (scans.length > 0) {
      targetScan = await readXmlScan(scans[0].filePath);
    }

    if (!targetScan) {
      // CDE-11: no saved scans — return an honest empty topology instead
      // of inventing a 4-host network with CRITICAL hosts.
      return NextResponse.json({
        success: true,
        synthetic: true,
        dataSource: 'none',
        scanTarget: null,
        scanArgs: null,
        startStr: null,
        layout,
        topology: { nodes: [], links: [] },
        geocodedHosts: [],
        totalHosts: 0,
        totalOpenPorts: 0
      });
    }

    const topology = generateTopology(targetScan, { layout });

    // Enrich hosts with GeoIP coordinates
    const geocodedHosts = (targetScan.hosts || []).map((h) => {
      const geo = geocodeIp(h.ip);
      return {
        ...h,
        geo
      };
    });

    return NextResponse.json({
      success: true,
      // Scan/topology data is real; GeoIP enrichment is synthetic
      // (null coords for unknown/private, runner 'none') -- say so
      // instead of a blanket synthetic:false.
      synthetic: false,
      geoSynthetic: true,
      runner: 'none',
      dataSource: 'saved-scan',
      scanTarget: targetScan.target,
      scanArgs: targetScan.args,
      startStr: targetScan.startStr,
      layout,
      topology,
      geocodedHosts,
      totalHosts: targetScan.hosts?.length || 0,
      totalOpenPorts: targetScan.totalOpenPorts || 0
    });
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}
