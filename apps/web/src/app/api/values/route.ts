import { NextResponse } from 'next/server';
import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import { listChartValues, exportStarterValues } from 'vigilante_lib/engine/helm.js';
import { ensureVigilanteConfig } from 'vigilante_lib/engine/config.js';
import { authorizeRequest, checkPermission } from '@/lib/authz';
import { readJsonBodyWithLimit } from '@/lib/request-body';
import { publicErrorMessage } from '@/lib/envelope';

export const dynamic = 'force-dynamic';

// R30/V40 + CDE-13: chart values files hold real secrets and GET requires
// only cluster:read, which viewer holds. Decision (CDE-13): content is
// gated behind cluster:write — cluster:read-only callers (viewers) get a
// keys-only skeleton (key paths, no values, no comments), so no redactor
// bypass can leak a value to them. cluster:write holders get content run
// through the redactor below (defense in depth; they could read the file
// on disk anyway, but the page round-trips GET content into POST save and
// must not overwrite real secrets with placeholders — POST refuses the
// marker). The redactor covers the CDE-13 bypasses: flow mappings on one
// line, URL query credentials, PEM/JWT value shapes under any key, plain
// scalar continuations, k8s data:/stringData: entries with innocuous key
// names, and cert/ca/tlsKey keys. It is still a heuristic over YAML text
// and errs toward redacting; the keys-only gate is the actual boundary.
export const VALUES_REDACTION_MARKER = '[REDACTED]';
export const VALUES_MAX_CONTENT_BYTES = 512 * 1024;

const SECRET_KEY_PATTERN =
  /(password|passwd|pwd|secret|token|api[-_]?key|private[-_]?key|public[-_]?key|access[-_]?key|signing[-_]?key|encryption[-_]?key|tls[-_]?key|tls[-_]?cert|client[-_]?secret|credential|dsn|connection[-_]?string|jwt|cookie|session|salt|hash|auth|bearer|certificate|keystore|truststore)/i;
// Exact key names the substring pattern cannot safely cover ('ca' would
// match half the dictionary as a substring).
const SECRET_KEY_EXACT = new Set(['key', 'cert', 'ca', 'tlskey', 'tlscert', 'keyfile', 'certfile', 'cafile', 'cacert']);

function isSecretKey(key: string): boolean {
  return SECRET_KEY_PATTERN.test(key) || SECRET_KEY_EXACT.has(key.toLowerCase());
}

const PEM_BEGIN = /-----BEGIN [A-Z0-9 ]*(PRIVATE KEY|CERTIFICATE)-----/;
const JWT_SHAPE = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/;

/** Redact credential shapes anywhere in a line: URL userinfo, URL query
 *  credentials, JWTs, and secret key/value pairs inside flow mappings. */
function redactValueShapes(line: string): { line: string; redacted: boolean } {
  let redacted = false;
  let out = line.replace(
    /([a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^\s/:@'"]+):[^\s/@'"]+@/g,
    (_m, prefix: string) => {
      redacted = true;
      return `${prefix}:${VALUES_REDACTION_MARKER}@`;
    }
  );
  // URL query credentials: ?token=...&password=... (userinfo handled above)
  out = out.replace(
    /([?&](?:token|password|passwd|secret|api[-_]?key|access[-_]?key|auth|signature|sig)=)[^&\s'"]+/gi,
    (_m, prefix: string) => {
      redacted = true;
      return `${prefix}${VALUES_REDACTION_MARKER}`;
    }
  );
  if (JWT_SHAPE.test(out)) {
    redacted = true;
    out = out.replace(new RegExp(JWT_SHAPE.source, 'g'), VALUES_REDACTION_MARKER);
  }
  // Flow mapping pairs on one line: config: {password: x, user: y}
  out = out.replace(
    /([{,]\s*)([A-Za-z0-9_.-]+)(\s*:\s*)([^,}\s][^,}]*)/g,
    (m, pre: string, key: string, sep: string) => {
      if (!isSecretKey(key)) return m;
      redacted = true;
      return `${pre}${key}${sep}${VALUES_REDACTION_MARKER}`;
    }
  );
  return { line: out, redacted };
}

export function redactValuesContent(content: string): { content: string; redacted: boolean } {
  let redacted = false;
  const lines = content.split('\n');
  const out: string[] = [];
  let blockScalarIndent: number | null = null;
  let secretScalarIndent: number | null = null;
  let dataSectionIndent: number | null = null;
  let inPemBlock = false;
  let pendingEnvSecret = false;
  for (const rawLine of lines) {
    const indent = rawLine.length - rawLine.trimStart().length;
    const trimmed = rawLine.trim();
    // PEM material under any key: redact from BEGIN to END inclusive.
    if (inPemBlock) {
      redacted = true;
      out.push(`${' '.repeat(indent)}${VALUES_REDACTION_MARKER}`);
      if (/-----END [A-Z0-9 ]*(PRIVATE KEY|CERTIFICATE)-----/.test(rawLine)) inPemBlock = false;
      continue;
    }
    if (PEM_BEGIN.test(rawLine)) {
      redacted = true;
      inPemBlock = !/-----END /.test(rawLine);
      const m = rawLine.match(/^(\s*-?\s*[^:#]+:)/);
      out.push(m ? `${m[1]} ${VALUES_REDACTION_MARKER}` : `${' '.repeat(indent)}${VALUES_REDACTION_MARKER}`);
      continue;
    }
    // Continuation of a secret block scalar: redact until dedent.
    if (blockScalarIndent !== null) {
      if (trimmed === '' || indent > blockScalarIndent) {
        if (trimmed !== '') redacted = true;
        out.push(trimmed === '' ? rawLine : `${' '.repeat(indent)}${VALUES_REDACTION_MARKER}`);
        continue;
      }
      blockScalarIndent = null;
    }
    // Plain-scalar continuation of a secret value (more-indented lines
    // with no key of their own belong to the previous secret scalar).
    if (secretScalarIndent !== null) {
      if (trimmed !== '' && indent > secretScalarIndent && !/^[^:#]+:/.test(trimmed)) {
        redacted = true;
        out.push(`${' '.repeat(indent)}${VALUES_REDACTION_MARKER}`);
        continue;
      }
      if (indent <= secretScalarIndent) secretScalarIndent = null;
    }
    if (dataSectionIndent !== null && trimmed !== '' && indent <= dataSectionIndent) {
      dataSectionIndent = null;
    }
    const match = rawLine.match(/^(\s*-?\s*)([^:#]+):(\s*)(.*)$/);
    if (!match) {
      const u = redactValueShapes(rawLine);
      if (u.redacted) redacted = true;
      out.push(u.line);
      continue;
    }
    const [, prefix, rawKey, , value] = match;
    const key = rawKey.trim().replace(/^["']|["']$/g, '');
    // k8s Secret data:/stringData: every entry is secret material,
    // whatever the key is called.
    if ((key === 'data' || key === 'stringData') && value.trim() === '') {
      dataSectionIndent = indent;
      out.push(rawLine);
      continue;
    }
    const inDataSection = dataSectionIndent !== null && indent > dataSectionIndent;
    // Env list: `- name: SOME_SECRET` then `value: ...` on a later line.
    if (key === 'name' && SECRET_KEY_PATTERN.test(value)) pendingEnvSecret = true;
    const secretKey =
      inDataSection || isSecretKey(key) || (key === 'value' && pendingEnvSecret);
    if (key === 'value') pendingEnvSecret = false;
    if (!secretKey) {
      const u = redactValueShapes(rawLine);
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
    if (value.trim() !== '') secretScalarIndent = indent;
    const quote = value.startsWith('"') || value.startsWith("'") ? value[0] : '';
    out.push(`${prefix}${rawKey}: ${quote}${VALUES_REDACTION_MARKER}${quote}`);
  }
  return { content: out.join('\n'), redacted };
}

/**
 * Keys-only skeleton for cluster:read-only callers (CDE-13): every mapping
 * key path with values, scalar content, and comments stripped. Nothing a
 * value could hide in survives — flow mappings collapse to their outer
 * key, block scalars to their key.
 */
export function valuesKeysOnly(content: string): string {
  const out: string[] = [];
  for (const rawLine of content.split('\n')) {
    const match = rawLine.match(/^(\s*-?\s*)([^:#{}[\],]+):(\s*)(.*)$/);
    if (!match) continue;
    const [, prefix, rawKey] = match;
    const key = rawKey.trim();
    if (!key || key.startsWith('#')) continue;
    out.push(`${prefix}${key}:`);
  }
  return out.join('\n');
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

    // CDE-13: values content requires cluster:write. cluster:read-only
    // callers (viewers) get the keys-only skeleton; write holders get
    // redacted content. The page round-trips GET content into POST save,
    // so POST refuses content carrying the redaction marker rather than
    // letting a save overwrite real secrets with placeholders.
    const writeCheck = await checkPermission(request, 'cluster:write');
    const canSeeContent = writeCheck.allowed;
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

        const redactedContent = canSeeContent
          ? redactValuesContent(content)
          : { content: valuesKeysOnly(content), redacted: true };

        // V40: no absolute filesystem paths to cluster:read holders.
        // `id` is the opaque handle POST save accepts instead of a path.
        return {
          id: `${c.moduleId}/${c.chartName}`,
          moduleId: c.moduleId,
          chartName: c.chartName,
          hasOverride,
          content: redactedContent.content,
          redacted: redactedContent.redacted,
          contentMode: canSeeContent ? 'redacted' : 'keys-only'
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
    // CDE-16: streaming byte cap (chunked bodies bypass declared length).
    const parsed = await readJsonBodyWithLimit(request, VALUES_MAX_CONTENT_BYTES + 65536);
    if (parsed.response) return parsed.response;
    const body = parsed.body as Record<string, unknown>;

    const { action = 'save', filePath, content, exportType = 'local' } = body as {
      action?: string;
      filePath?: unknown;
      content?: unknown;
      exportType?: string;
    };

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
