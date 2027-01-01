import { NextResponse } from 'next/server';
import { globalModuleRegistry } from 'vigilante_lib/modules/registry.js';
import { loadConfig } from 'vigilante_lib/engine/config.js';
import { ensureNamespace } from 'vigilante_lib/engine/k8s.js';
import { setupCertificates } from 'vigilante_lib/engine/certs.js';
import { authorizeRequest } from '@/lib/authz';
import { publicErrorMessage } from '@/lib/envelope';
import { readJsonBodyWithLimit } from '@/lib/request-body';

export const dynamic = 'force-dynamic';

// NEW-3 defense-in-depth: module install logs are returned to the
// caller, so credential-shaped log lines are redacted before they
// leave the server (modules must also never log secrets).
function redactLogLine(msg: string): string {
  return msg.replace(
    /((?:password|passwd|secret|token|credential)[^:=\n]*[:=]\s*)\S+/gi,
    '$1[redacted]'
  );
}

export async function GET(request: Request) {
  const { searchParams } = new URL(request.url);
  const namespace = searchParams.get('namespace') || 'default';

  const denied = await authorizeRequest(request, 'modules:read', { namespace });
  if (denied) return denied;

  try {
    const config = loadConfig();
    const clusterName = config.defaults?.clusterName || 'vigilante-dev';
    // AB-15: provider from config threads to every status call.
    const provider = config.defaults?.clusterProvider || null;
    const domain = config.defaults?.domain || 'vigilante.local';

    const allModules = globalModuleRegistry.getAll();
    const modulesStatus = await Promise.all(
      allModules.map(async (m) => {
        try {
          const status = await m.status({
            domain, clusterName, namespace, provider, options: { provider }
          });
          const endpoints = status.installed
            ? await m.getEndpoints({ domain, namespace }).catch(() => [])
            : [];
          return {
            id: m.id,
            name: m.name,
            description: m.description,
            dependencies: m.dependencies || [],
            ...status,
            endpoints
          };
        } catch (err: unknown) {
          // CDE-9: a failed status is Unknown, never installed:false,
          // and internals stay server-side (publicErrorMessage).
          return {
            id: m.id,
            name: m.name,
            description: m.description,
            dependencies: m.dependencies || [],
            installed: null,
            status: 'Unknown',
            error: publicErrorMessage(err),
            endpoints: []
          };
        }
      })
    );

    return NextResponse.json({
      success: true,
      clusterName,
      provider,
      domain,
      namespace,
      modules: modulesStatus
    });
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err), modules: [] }, { status: 500 });
  }
}

export async function POST(request: Request) {
  try {
    const parsed = await readJsonBodyWithLimit(request, 64 * 1024);
    if (parsed.response) return parsed.response;
    const body = (parsed.body ?? {}) as Record<string, unknown>;
    const { action = 'install', moduleId, namespace = 'default' } = body as {
      action?: string; moduleId?: string; namespace?: string;
    };
    // H2 fix: modules:deploy must not widen into arbitrary Helm values
    // files (customValuesPath/Dir/values) or privileged DinD. Only a
    // boolean allowlist crosses; enableDind needs operator opt-in
    // VIGILANTE_ALLOW_DIND=true in the server environment.
    const rawOptions =
      body.options && typeof body.options === 'object' && !Array.isArray(body.options)
        ? (body.options as Record<string, unknown>) : {};
    const callerOptions: Record<string, unknown> = {};
    if (typeof rawOptions.enableIngress === 'boolean') callerOptions.enableIngress = rawOptions.enableIngress;
    if (rawOptions.enableDind === true && process.env.VIGILANTE_ALLOW_DIND === 'true') callerOptions.enableDind = true;

    const denied = await authorizeRequest(request, 'modules:deploy', { moduleId, namespace });
    if (denied) return denied;

    const config = loadConfig();
    const clusterName = config.defaults?.clusterName || 'vigilante-dev';
    const provider = config.defaults?.clusterProvider || null;
    const domain = config.defaults?.domain || 'vigilante.local';
    const options = { ...callerOptions, provider };

    const mod = globalModuleRegistry.get(moduleId);
    if (!mod) {
      return NextResponse.json({ success: false, error: `Module ${moduleId} not found` }, { status: 404 });
    }

    const logs: string[] = [];
    const onLog = (msg: string) => logs.push(redactLogLine(String(msg)));

    if (action === 'install') {
      await ensureNamespace(namespace, { onLog, clusterName, provider, requireContext: true });
      const certs = await setupCertificates(domain, { clusterName, instanceName: clusterName });

      const result = await mod.install({
        domain,
        certPath: certs.certPath,
        keyPath: certs.keyPath,
        clusterName,
        namespace,
        provider,
        onLog,
        options
      });
      if (result && result.success === false) {
        return NextResponse.json(
          { success: false, action: 'install-incomplete', moduleId, logs },
          { status: 502 }
        );
      }
      return NextResponse.json({ success: true, action: 'installed', moduleId, logs });
    }

    if (action === 'uninstall') {
      const result = await mod.uninstall({
        clusterName,
        namespace,
        provider,
        options,
        onLog
      });
      if (result && result.success === false) {
        return NextResponse.json(
          { success: false, action: 'uninstall-incomplete', moduleId, logs, result },
          { status: 502 }
        );
      }
      return NextResponse.json({ success: true, action: 'uninstalled', moduleId, logs, result: result || null });
    }

    if (action === 'reset') {
      const result = await globalModuleRegistry.resetModule({
        moduleId,
        domain,
        namespace,
        clusterName,
        provider,
        options,
        onLog
      });
      return NextResponse.json({ success: true, action: 'reset', moduleId, logs, result });
    }

    return NextResponse.json({ success: false, error: 'Unknown action' }, { status: 400 });
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}
