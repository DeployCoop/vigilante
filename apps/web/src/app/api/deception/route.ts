import { NextResponse } from 'next/server';
import {
  listActiveCanaries,
  triggerCanaryAlarm,
  generateDecoyDeploymentYaml,
  generateCanarySecret,
  generateCanaryServiceAccount
} from 'vigilante_lib/engine/deception.js';
import { authorizeRequest } from '@/lib/authz';
import { publicErrorMessage } from '@/lib/envelope';
import { readJsonBodyWithLimit, isSafeId, isDnsLabel } from '@/lib/request-body';

export const dynamic = 'force-dynamic';

export async function GET(req: Request) {
  const denied = await authorizeRequest(req, 'telemetry:read');
  if (denied) return denied;

  try {
    const canaries = await listActiveCanaries();
    return NextResponse.json({
      success: true,
      canaries
    });
  } catch (err: unknown) {
    return NextResponse.json(
      {
        success: false,
        error: publicErrorMessage(err),
        canaries: []
      },
      { status: 500 }
    );
  }
}

export async function POST(request: Request) {
  const denied = await authorizeRequest(request, 'simulations:run');
  if (denied) return denied;

  try {
    const parsed = await readJsonBodyWithLimit(request, 65536);
    if (parsed.response) return parsed.response;
    const body = (parsed.body ?? {}) as Record<string, unknown>;

    const { action = 'deploy', canaryId, type = 'smb', name, namespace = 'default' } =
      body as { action?: unknown; canaryId?: unknown; type?: unknown; name?: unknown; namespace?: unknown };

    // CDE-16: name/namespace are interpolated into YAML manifests.
    if (!isDnsLabel(namespace)) {
      return NextResponse.json({ success: false, error: 'Invalid namespace' }, { status: 400 });
    }
    if (name !== undefined && !isDnsLabel(name)) {
      return NextResponse.json({ success: false, error: 'Invalid name' }, { status: 400 });
    }
    if (typeof type !== 'string' || type.length > 64 || !/^[a-z0-9-]+$/i.test(type)) {
      return NextResponse.json({ success: false, error: 'Invalid type' }, { status: 400 });
    }
    // CDE-17: scoped grants re-checked against the concrete namespace.
    const scopedDenied = await authorizeRequest(request, 'simulations:run', { namespace: namespace as string });
    if (scopedDenied) return scopedDenied;

    if (action === 'alarm') {
      if (!isSafeId(canaryId)) {
        return NextResponse.json({ success: false, error: 'canaryId is required for alarm' }, { status: 400 });
      }
      // CDE-16: the attacker IP is fabricated for the simulation; say so
      // in the response so no consumer treats it as a real source, and
      // note autoContain may act on that fabricated attribution.
      const alarmResult = await triggerCanaryAlarm(canaryId as string, {
        attackerIp: '198.51.100.77',
        triggerAction: 'Simulated Tripwire Access',
        autoContain: true
      });
      return NextResponse.json({
        success: true,
        synthetic: true,
        simulated: true,
        attackerIpSource: 'fabricated-for-simulation',
        alarmResult
      });
    }

    // Deploy or generate canary manifests
    let result: string | null = null;
    if (type === 'sa' || type === 'serviceaccount') {
      result = generateCanaryServiceAccount((name as string) || 'cluster-admin-backup', namespace as string);
    } else if (type === 'secret' || type === 'token') {
      result = generateCanarySecret((name as string) || 'production-db-credentials', namespace as string);
    } else {
      result = generateDecoyDeploymentYaml(type as string, { name: name as string | undefined, namespace: namespace as string });
    }

    return NextResponse.json({
      success: true,
      manifest: result
    });
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}
