import { NextResponse } from 'next/server';
import {
  listInstances,
  deleteInstance,
  saveInstanceMetadata
} from 'vigilante_lib/engine/instances.js';
import { loadConfig } from 'vigilante_lib/engine/config.js';
import { authorizeRequest } from '@/lib/authz';
import { publicErrorMessage } from '@/lib/envelope';
import { readJsonBodyWithLimit, isDnsLabel, isDnsHostname } from '@/lib/request-body';

export const dynamic = 'force-dynamic';

export async function GET(req: Request) {
  const denied = await authorizeRequest(req, 'cluster:read');
  if (denied) return denied;

  try {
    const instances = await listInstances();
    const config = loadConfig();
    const activeCluster = config.defaults?.clusterName || 'vigilante-dev';

    return NextResponse.json({
      success: true,
      activeCluster,
      instances
    });
  } catch (err: unknown) {
    return NextResponse.json(
      {
        success: false,
        error: publicErrorMessage(err),
        instances: []
      },
      { status: 500 }
    );
  }
}

export async function POST(request: Request) {
  const denied = await authorizeRequest(request, 'cluster:write');
  if (denied) return denied;

  try {
    const parsed = await readJsonBodyWithLimit(request, 65536);
    if (parsed.response) return parsed.response;
    const body = (parsed.body ?? {}) as Record<string, unknown>;
    const { instanceName, domain = 'vigilante.local', ip = '127.0.0.1', provider = 'k3d' } =
      body as { instanceName?: unknown; domain?: unknown; ip?: unknown; provider?: unknown };

    // CDE-16: instanceName becomes a cluster name / directory name;
    // domain/ip/provider are persisted and later interpolated.
    if (!isDnsLabel(instanceName)) {
      return NextResponse.json({ success: false, error: 'instanceName must be a DNS label' }, { status: 400 });
    }
    if (!isDnsHostname(domain)) {
      return NextResponse.json({ success: false, error: 'Invalid domain' }, { status: 400 });
    }
    if (typeof ip !== 'string' || !/^(\d{1,3}\.){3}\d{1,3}$/.test(ip) || ip.split('.').some((o) => Number(o) > 255)) {
      return NextResponse.json({ success: false, error: 'Invalid ip' }, { status: 400 });
    }
    if (provider !== 'k3d' && provider !== 'k3s') {
      return NextResponse.json({ success: false, error: "provider must be 'k3d' or 'k3s'" }, { status: 400 });
    }
    // CDE-17: scoped grants re-checked against the concrete cluster.
    const scopedDenied = await authorizeRequest(request, 'cluster:write', { clusterName: instanceName });
    if (scopedDenied) return scopedDenied;

    const saved = await saveInstanceMetadata(instanceName, {
      clusterName: instanceName,
      domain: domain as string,
      ip: ip as string,
      provider: provider as string,
      createdAt: new Date().toISOString()
    });

    return NextResponse.json({
      success: true,
      saved
    });
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}

export async function DELETE(request: Request) {
  const denied = await authorizeRequest(request, 'cluster:write');
  if (denied) return denied;

  try {
    const { searchParams } = new URL(request.url);

    const instanceName = searchParams.get('instanceName');
    const deleteCluster = searchParams.get('deleteCluster') === 'true';
    // A-19: explicit force removes local state even when cluster
    // deletion failed (result still reports success:false, forced:true).
    const force = searchParams.get('force') === 'true';

    if (!isDnsLabel(instanceName)) {
      return NextResponse.json({ success: false, error: 'instanceName must be a DNS label' }, { status: 400 });
    }
    const scopedDenied = await authorizeRequest(request, 'cluster:write', { clusterName: instanceName });
    if (scopedDenied) return scopedDenied;

    const result = await deleteInstance(instanceName, { deleteCluster, force });
    if (!result.success) {
      return NextResponse.json(
        { ...result, deleted: null },
        { status: result.keptInstanceDir ? 409 : 500 }
      );
    }
    return NextResponse.json({ ...result, deleted: instanceName });
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}
