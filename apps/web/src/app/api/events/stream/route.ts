import { NextRequest } from 'next/server';
import { authorizeRequest } from '@/lib/authz';

export const dynamic = 'force-dynamic';

/**
 * CDE-10 (V35 residual): this stream previously re-emitted four hardcoded
 * sample events (falco shell-spawn CRITICAL, suricata SQLi, zeek DNS
 * tunneling, /etc/shadow read) every 3.5s with fresh timestamps/ids and no
 * synthetic flag — any telemetry:read consumer (UI, SIEM forwarder) saw a
 * perpetual live intrusion. There is no live event source wired to this
 * route, so it now emits only an honest heartbeat that says so:
 * `synthetic: true`, `dataSource: 'none'`, and no fabricated telemetry
 * events. Wire a real falco/suricata/zeek source here before emitting
 * `event: telemetry` again; sample events must never carry fresh
 * timestamps or a real source name.
 */
export async function GET(req: NextRequest) {
  const denied = await authorizeRequest(req, 'telemetry:read');
  if (denied) return denied;

  const encoder = new TextEncoder();

  const stream = new ReadableStream({
    start(controller) {
      const heartbeat = () =>
        encoder.encode(
          `event: heartbeat\ndata: ${JSON.stringify({
            status: 'connected',
            synthetic: true,
            dataSource: 'none',
            events: [],
            message: 'No live telemetry source is wired to this stream; no events are being fabricated.',
            time: new Date().toISOString()
          })}\n\n`
        );
      try {
        controller.enqueue(heartbeat());
      } catch {
        return;
      }
      const interval = setInterval(() => {
        try {
          controller.enqueue(heartbeat());
        } catch {
          clearInterval(interval);
        }
      }, 15000);

      req.signal.addEventListener('abort', () => {
        clearInterval(interval);
        try {
          controller.close();
        } catch {
          // Already closed by the client disconnect.
        }
      });
    }
  });

  return new Response(stream, {
    headers: {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive'
    }
  });
}
