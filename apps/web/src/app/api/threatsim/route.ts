import { NextResponse } from 'next/server';
import {
  listAvailablePlaybooks,
  loadPlaybook,
  executeThreatPlaybook
} from 'vigilante_lib/engine/threats.js';
import { loadConfig } from 'vigilante_lib/engine/config.js';
import { authorizeRequest } from '@/lib/authz';
import { publicErrorMessage } from '@/lib/envelope';
import { readJsonBodyWithLimit, isSafeId, isDnsLabel } from '@/lib/request-body';

export const dynamic = 'force-dynamic';

export async function GET(req: Request) {
  const denied = await authorizeRequest(req, 'telemetry:read');
  if (denied) return denied;

  try {
    const playbooks = await listAvailablePlaybooks();
    const config = loadConfig();
    const domain = config.defaults?.domain || 'vigilante.local';

    return NextResponse.json({
      success: true,
      domain,
      playbooks
    });
  } catch (err: unknown) {
    return NextResponse.json(
      {
        success: false,
        error: publicErrorMessage(err),
        playbooks: []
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

    const { playbookId, namespace = 'opensearch' } = body as { playbookId?: unknown; namespace?: unknown };

    if (!isSafeId(playbookId)) {
      return NextResponse.json({ success: false, error: 'playbookId is required' }, { status: 400 });
    }
    if (!isDnsLabel(namespace)) {
      return NextResponse.json({ success: false, error: 'Invalid namespace' }, { status: 400 });
    }
    // CDE-17: scoped grants re-checked against the concrete namespace.
    const scopedDenied = await authorizeRequest(request, 'simulations:run', { namespace: namespace as string });
    if (scopedDenied) return scopedDenied;

    const playbook = await loadPlaybook(playbookId as string);
    if (!playbook) {
      return NextResponse.json({ success: false, error: `Playbook ${playbookId} not found` }, { status: 404 });
    }

    const logs: string[] = [];
    const cfg = loadConfig();
    const execution = await executeThreatPlaybook({
      playbook,
      namespace: namespace as string,
      clusterName: cfg.defaults?.clusterName,
      provider: cfg.defaults?.clusterProvider,
      onLog: (line: string) => {
        logs.push(line);
      }
    });

    // CDE-16: success must reflect the execution result, not merely
    // that the call returned.
    const exec = execution as { success?: unknown; ok?: unknown; status?: unknown } | null;
    const failed =
      exec?.success === false ||
      exec?.ok === false ||
      (typeof exec?.status === 'string' && /^(failed|error)$/i.test(exec.status));
    return NextResponse.json(
      {
        success: !failed,
        synthetic: true,
        execution,
        logs
      },
      { status: failed ? 502 : 200 }
    );
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}
