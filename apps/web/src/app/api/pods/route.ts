import { NextResponse } from 'next/server';
import { getPodsWide } from 'vigilante_lib/engine/pods.js';
import { loadConfig } from 'vigilante_lib/engine/config.js';
import { resolveKubeContext, getKubeExecutionEnv } from 'vigilante_lib/engine/cluster.js';
import { execa } from 'execa';
import { authorizeRequest } from '@/lib/authz';
import { publicErrorMessage } from '@/lib/envelope';

export const dynamic = 'force-dynamic';

// DNS-1123 label (namespace, container) / subdomain (pod name). Rejecting
// anything else — in particular a leading '-' — stops kubectl flag
// injection through positional arguments (V41); execa's arg array only
// prevents shell injection.
const DNS_LABEL = /^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/;
const DNS_SUBDOMAIN = /^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$/;

function validName(value: string | null, re: RegExp, max: number): boolean {
  return !!value && value.length <= max && !value.startsWith('-') && re.test(value);
}

export async function GET(request: Request) {
  const { searchParams } = new URL(request.url);
  const namespace = searchParams.get('namespace') || null;
  const podName = searchParams.get('pod');
  const action = searchParams.get('action'); // 'describe' | 'logs'
  const container = searchParams.get('container') || undefined;

  // V41: always pass a scope target. Omitting namespace (or 'all') lists
  // every namespace, so it is scoped as 'all' — a namespace-scoped grant
  // must not silently widen to cluster-wide. Logs/describe can expose
  // secrets, so they require cluster:write, not cluster:read.
  const isPodAction = !!(podName && namespace && action);
  const denied = await authorizeRequest(
    request,
    isPodAction ? 'cluster:write' : 'cluster:read',
    { namespace: namespace || 'all' }
  );
  if (denied) return denied;

  try {
    if (namespace && namespace !== 'all' && !validName(namespace, DNS_LABEL, 63)) {
      return NextResponse.json({ success: false, error: 'Invalid namespace' }, { status: 400 });
    }
    if (action && action !== 'logs' && action !== 'describe') {
      return NextResponse.json({ success: false, error: 'Invalid action' }, { status: 400 });
    }
    if (podName && !validName(podName, DNS_SUBDOMAIN, 253)) {
      return NextResponse.json({ success: false, error: 'Invalid pod name' }, { status: 400 });
    }
    if (container && !validName(container, DNS_LABEL, 63)) {
      return NextResponse.json({ success: false, error: 'Invalid container name' }, { status: 400 });
    }

    const config = loadConfig();
    const clusterName = config.defaults?.clusterName || 'vigilante-dev';

    if (isPodAction) {
      const kubeEnv = getKubeExecutionEnv();
      const targetCtx = await resolveKubeContext(clusterName, config.defaults?.clusterProvider, kubeEnv);
      if (!targetCtx) {
        // Fail closed: no context means kubectl would hit the ambient
        // cluster, which may not be the configured one.
        return NextResponse.json(
          { success: false, error: 'Could not resolve kube context for the configured cluster' },
          { status: 502 }
        );
      }
      const ctxArgs = ['--context', targetCtx];

      const args =
        action === 'logs'
          ? ['logs', podName as string, '-n', namespace as string, '--tail=150', ...ctxArgs, ...(container ? ['-c', container] : [])]
          : ['describe', 'pod', podName as string, '-n', namespace as string, ...ctxArgs];
      try {
        const { stdout } = await execa('kubectl', args, { env: kubeEnv });
        return NextResponse.json({ success: true, output: stdout || '(No output returned)' });
      } catch (err: unknown) {
        // V41 failure honesty: a kubectl failure is not success with the
        // error text as "output" (which also leaked internals, R58).
        console.error('[pods] kubectl failed:', err);
        return NextResponse.json(
          { success: false, error: 'kubectl command failed' },
          { status: 502 }
        );
      }
    }

    const pods = await getPodsWide({
      clusterName,
      provider: config.defaults?.clusterProvider || null,
      kubeEnv: getKubeExecutionEnv(),
      namespace: namespace === 'all' ? null : namespace
    });

    const namespaces = Array.from(new Set(pods.map((p) => p.namespace))).sort();

    return NextResponse.json({
      success: true,
      clusterName,
      namespaces,
      pods
    });
  } catch (err: unknown) {
    return NextResponse.json(
      {
        success: false,
        error: publicErrorMessage(err),
        pods: [],
        namespaces: []
      },
      { status: 500 }
    );
  }
}
