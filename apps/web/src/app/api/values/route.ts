import { NextResponse } from 'next/server';
import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import { listChartValues, exportStarterValues } from 'vigilante_lib/engine/helm.js';
import { getVigilanteConfigFile, getVigilanteValuesDir, ensureVigilanteConfig } from 'vigilante_lib/engine/config.js';
import { authorizeRequest } from '@/lib/authz';
import { publicErrorMessage } from '@/lib/envelope';

export const dynamic = 'force-dynamic';

// R30: chart values files hold real secrets (bloodhound Neo4j password,
// openvas admin password, vigil-soc postgresPassword, operator XDG
// overrides), and GET requires only cluster:read, which viewer holds.
// Secret-looking keys are redacted line-by-line before serving.
// Limitation: only the value on the key's own line is redacted — a
// block-scalar secret (key: | with the value on following lines) is
// not; none of the shipped values files uses one.
export const VALUES_REDACTION_MARKER = '[REDACTED]';

const SECRET_KEY_PATTERN = /(password|passwd|pwd|secret|token|api[-_]?key|private[-_]?key|access[-_]?key|client[-_]?secret)/i;

export function redactValuesContent(content: string): { content: string; redacted: boolean } {
  let redacted = false;
  const lines = content.split('\n').map((line) => {
    const match = line.match(/^(\s*[^:#]+:\s*)(.*)$/);
    if (!match) return line;
    const [, keyPart, value] = match;
    if (!SECRET_KEY_PATTERN.test(keyPart)) return line;
    redacted = true;
    const quote = value.startsWith('"') || value.startsWith("'") ? value[0] : '';
    return `${keyPart}${quote}${VALUES_REDACTION_MARKER}${quote}`;
  });
  return { content: lines.join('\n'), redacted };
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
    const configFile = getVigilanteConfigFile();
    const xdgValuesDir = getVigilanteValuesDir();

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
        const targetPath = c.userOverridePath || c.defaultPath;

        if (c.userOverridePath && fsSync.existsSync(c.userOverridePath)) {
          hasOverride = true;
          content = await fs.readFile(c.userOverridePath, 'utf8').catch(() => '');
        } else if (c.defaultPath && fsSync.existsSync(c.defaultPath)) {
          content = await fs.readFile(c.defaultPath, 'utf8').catch(() => '');
        }

        const redactedContent = redactValuesContent(content);

        return {
          moduleId: c.moduleId,
          chartName: c.chartName,
          defaultPath: c.defaultPath,
          userOverridePath: c.userOverridePath,
          xdgPath: c.xdgPath,
          targetPath,
          hasOverride,
          content: redactedContent.content,
          redacted: redactedContent.redacted
        };
      })
    );

    return NextResponse.json({
      success: true,
      configFile,
      xdgValuesDir,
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
    const body = await request.json();

    const { action = 'save', filePath, content, exportType = 'local' } = body;

    if (action === 'export') {
      const exported = await exportStarterValues({
        useXdg: exportType === 'xdg'
      });
      return NextResponse.json({ success: true, exported });
    }

    if (action === 'save') {
      if (!filePath || typeof content !== 'string') {
        return NextResponse.json({ success: false, error: 'filePath and content are required' }, { status: 400 });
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
      const resolved = path.resolve(filePath);
      if (!allowed.has(resolved)) {
        return NextResponse.json({ success: false, error: 'filePath is not a chart values file' }, { status: 403 });
      }

      await fs.mkdir(path.dirname(resolved), { recursive: true });
      await fs.writeFile(resolved, content, 'utf8');

      return NextResponse.json({ success: true, saved: filePath });
    }

    return NextResponse.json({ success: false, error: 'Unknown action' }, { status: 400 });
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}
