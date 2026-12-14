import { NextResponse } from 'next/server';
import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import { listChartValues, exportStarterValues } from 'vigilante_lib/engine/helm.js';
import { ensureVigilanteConfig } from 'vigilante_lib/engine/config.js';
import { authorizeRequest } from '@/lib/authz';
import { publicErrorMessage } from '@/lib/envelope';

export const dynamic = 'force-dynamic';

// R30/V40: chart values files hold real secrets and GET requires only
// cluster:read, which viewer holds. Secret-looking values are redacted
// before serving, including the bypasses the old line regex missed:
// credential/dsn/jwt/cookie/session/signingKey/encryptionKey/salt/hash/
// auth keys, bare `key:` entries, URL userinfo passwords, env-list
// `value:` lines under a secret `name:`, and block scalars (value on
// following indented lines). This is still a heuristic over YAML text —
// it errs toward redacting.
export const VALUES_REDACTION_MARKER = '[REDACTED]';
export const VALUES_MAX_CONTENT_BYTES = 512 * 1024;

const SECRET_KEY_PATTERN =
  /(password|passwd|pwd|secret|token|api[-_]?key|private[-_]?key|public[-_]?key|access[-_]?key|signing[-_]?key|encryption[-_]?key|client[-_]?secret|credential|dsn|connection[-_]?string|jwt|cookie|session|salt|hash|auth|bearer|certificate|keystore|truststore)/i;

function redactUrlUserinfo(line: string): { line: string; redacted: boolean } {
  let redacted = false;
  const out = line.replace(
    /([a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^\s/:@'"]+):[^\s/@'"]+@/g,
    (_m, prefix: string) => {
      redacted = true;
      return `${prefix}:${VALUES_REDACTION_MARKER}@`;
    }
  );
  return { line: out, redacted };
}

export function redactValuesContent(content: string): { content: string; redacted: boolean } {
  let redacted = false;
  const lines = content.split('\n');
  const out: string[] = [];
  let blockScalarIndent: number | null = null;
  let pendingEnvSecret = false;
  for (const rawLine of lines) {
    const indent = rawLine.length - rawLine.trimStart().length;
    // Continuation of a secret block scalar: redact until dedent.
    if (blockScalarIndent !== null) {
      if (rawLine.trim() === '' || indent > blockScalarIndent) {
        if (rawLine.trim() !== '') redacted = true;
        out.push(rawLine.trim() === '' ? rawLine : `${' '.repeat(indent)}${VALUES_REDACTION_MARKER}`);
        continue;
      }
      blockScalarIndent = null;
    }
    const match = rawLine.match(/^(\s*-?\s*)([^:#]+):(\s*)(.*)$/);
    if (!match) {
      const u = redactUrlUserinfo(rawLine);
      if (u.redacted) redacted = true;
      out.push(u.line);
      continue;
    }
    const [, prefix, rawKey, , value] = match;
    const key = rawKey.trim().replace(/^["']|["']$/g, '');
    // Env list: `- name: SOME_SECRET` then `value: ...` on a later line.
    if (key === 'name' && SECRET_KEY_PATTERN.test(value)) pendingEnvSecret = true;
    const isSecretKey =
      SECRET_KEY_PATTERN.test(key) || key === 'key' || (key === 'value' && pendingEnvSecret);
    if (key === 'value') pendingEnvSecret = false;
    if (!isSecretKey) {
      const u = redactUrlUserinfo(rawLine);
      if (u.redacted) redacted = true;
      out.push(u.line);
      continue;
    }
    redacted = true;
    if (/^[|>][+-]?\d*\s*(#.*)?$/.test(value.trim())) {
      blockScalarIndent = indent;
      out.push(`${prefix}${rawKey}: ${VALUES_REDACTION_MARKER}`);
      continue;
    }
    const quote = value.startsWith('"') || value.startsWith("'") ? value[0] : '';
    out.push(`${prefix}${rawKey}: ${quote}${VALUES_REDACTION_MARKER}${quote}`);
  }
  return { content: out.join('\n'), redacted };
}

export async function GET(request: Request) {
  const denied = await authorizeRequest(request, 'cluster:read');
  if (denied) return denied;

  try {
    // No ?file= branch: it used to read any server-readable path for any
    // cluster:read holder (viewer included), e.g. authz.yaml with its
    // password and token hashes. Chart contents are served below from the
    // chart set only, and nothing else in this route reads a caller path.
    await ensureVigilanteConfig();

    const charts = await listChartValues();

    // Map chart items with their content/status. Secret-looking values
    // are redacted (see redactValuesContent): viewers get the shape of
    // the file, never the credentials in it. The page round-trips GET
    // content into POST save, so POST refuses content carrying the
    // redaction marker rather than letting a save overwrite real
    // secrets with placeholders.
    const chartItems = await Promise.all(
      charts.map(async (c) => {
        let content = '';
        let hasOverride = false;

        if (c.userOverridePath && fsSync.existsSync(c.userOverridePath)) {
          hasOverride = true;
          content = await fs.readFile(c.userOverridePath, 'utf8').catch(() => '');
        } else if (c.defaultPath && fsSync.existsSync(c.defaultPath)) {
          content = await fs.readFile(c.defaultPath, 'utf8').catch(() => '');
        }

        const redactedContent = redactValuesContent(content);

        // V40: no absolute filesystem paths to cluster:read holders.
        // `id` is the opaque handle POST save accepts instead of a path.
        return {
          id: `${c.moduleId}/${c.chartName}`,
          moduleId: c.moduleId,
          chartName: c.chartName,
          hasOverride,
          content: redactedContent.content,
          redacted: redactedContent.redacted
        };
      })
    );

    return NextResponse.json({
      success: true,
      charts: chartItems
    });
  } catch (err: unknown) {
    return NextResponse.json(
      {
        success: false,
        error: publicErrorMessage(err),
        charts: []
      },
      { status: 500 }
    );
  }
}

export async function POST(request: Request) {
  const denied = await authorizeRequest(request, 'cluster:write');
  if (denied) return denied;

  try {
    const declared = Number(request.headers.get('content-length') || 0);
    if (declared > VALUES_MAX_CONTENT_BYTES + 65536) {
      return NextResponse.json({ success: false, error: 'Request body too large' }, { status: 413 });
    }
    const body = await request.json();

    const { action = 'save', filePath, content, exportType = 'local' } = body;

    if (action === 'export') {
      const exported = await exportStarterValues({
        useXdg: exportType === 'xdg'
      });
      return NextResponse.json({ success: true, exported });
    }

    if (action === 'save') {
      if (!filePath || typeof filePath !== 'string' || typeof content !== 'string') {
        return NextResponse.json({ success: false, error: 'filePath and content are required' }, { status: 400 });
      }
      if (Buffer.byteLength(content, 'utf8') > VALUES_MAX_CONTENT_BYTES) {
        return NextResponse.json({ success: false, error: 'Content too large' }, { status: 413 });
      }
      if (content.includes('\0')) {
        return NextResponse.json({ success: false, error: 'Content is not valid YAML text' }, { status: 400 });
      }

      // The values page round-trips GET content into this save, and GET
      // redacts secrets to [REDACTED]. Refuse a save carrying the marker
      // rather than overwriting real credentials with placeholders: the
      // operator must replace each placeholder with a real value first,
      // or edit the file directly.
      if (content.includes(VALUES_REDACTION_MARKER)) {
        return NextResponse.json(
          { success: false, error: `Content contains ${VALUES_REDACTION_MARKER} placeholders from the redacted view — replace each placeholder with a real value before saving, or edit the file directly` },
          { status: 400 }
        );
      }

      // Containment: only chart values files this route itself serves may
      // be written — a chart's default, its existing override, or its
      // canonical XDG override location. Any other path (config, secrets,
      // credentials, outside the chart set) is rejected even for
      // cluster:write holders. Paths are resolved before comparison so
      // relative, absolute, and ..-containing spellings of the same file
      // compare equal.
      const charts = await listChartValues();
      const allowed = new Set<string>();
      for (const c of charts) {
        if (c.defaultPath) allowed.add(path.resolve(c.defaultPath));
        if (c.userOverridePath) allowed.add(path.resolve(c.userOverridePath));
        if (c.xdgPath) allowed.add(path.resolve(c.xdgPath));
      }
      // `filePath` may be the opaque chart id GET returns (preferred —
      // GET no longer discloses paths) or a legacy absolute path.
      let resolved = path.resolve(filePath);
      if (!allowed.has(resolved)) {
        const byId = charts.find((c) => `${c.moduleId}/${c.chartName}` === filePath || c.moduleId === filePath || c.chartName === filePath);
        const target = byId?.xdgPath || byId?.userOverridePath || byId?.defaultPath;
        if (!target) {
          return NextResponse.json({ success: false, error: 'filePath is not a chart values file' }, { status: 403 });
        }
        resolved = path.resolve(target);
      }
      // V40 realpath containment: a symlinked values file (or symlinked
      // parent dir) must not redirect the write outside the allowed set.
      const realAllowed = new Set<string>();
      for (const a of allowed) {
        try {
          realAllowed.add(fsSync.realpathSync(a));
        } catch {
          try {
            realAllowed.add(path.join(fsSync.realpathSync(path.dirname(a)), path.basename(a)));
          } catch {
            realAllowed.add(a);
          }
        }
      }
      let realTarget: string;
      try {
        realTarget = fsSync.realpathSync(resolved);
      } catch {
        await fs.mkdir(path.dirname(resolved), { recursive: true });
        realTarget = path.join(fsSync.realpathSync(path.dirname(resolved)), path.basename(resolved));
      }
      if (!realAllowed.has(realTarget)) {
        return NextResponse.json({ success: false, error: 'filePath resolves outside the chart values set' }, { status: 403 });
      }

      await fs.mkdir(path.dirname(realTarget), { recursive: true });
      await fs.writeFile(realTarget, content, { encoding: 'utf8', mode: 0o600 });
      await fs.chmod(realTarget, 0o600).catch(() => {});

      return NextResponse.json({ success: true, saved: true });
    }

    return NextResponse.json({ success: false, error: 'Unknown action' }, { status: 400 });
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}
