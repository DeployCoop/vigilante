import { NextResponse } from 'next/server';
import fs from 'node:fs';
import path from 'node:path';
import { runPipelineAudit, generateSarifReport } from 'vigilante_lib/engine/audit.js';
import { authorizeRequest } from '@/lib/authz';
import { publicErrorMessage } from '@/lib/envelope';
import { readJsonBodyWithLimit } from '@/lib/request-body';

export const dynamic = 'force-dynamic';

const FAIL_ON_LEVELS = new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']);

/**
 * V36: running a pipeline audit executes a filesystem scan, so both GET
 * and POST require scans:run (GET previously needed only scans:read),
 * and the target path is contained under the audit root
 * (VIGILANTE_AUDIT_ROOT, default the server working directory) after
 * realpath resolution — no scanning arbitrary server-readable trees.
 */
function resolveAuditPath(input: unknown): string | null {
  if (typeof input !== 'string' || input.length === 0 || input.length > 1024) return null;
  const root = path.resolve(process.env.VIGILANTE_AUDIT_ROOT || process.cwd());
  let realRoot: string;
  try {
    realRoot = fs.realpathSync(root);
  } catch {
    return null;
  }
  const resolved = path.resolve(realRoot, input);
  let real: string;
  try {
    real = fs.realpathSync(resolved);
  } catch {
    return null;
  }
  if (real !== realRoot && !real.startsWith(realRoot + path.sep)) return null;
  try {
    if (!fs.statSync(real).isDirectory()) return null;
  } catch {
    return null;
  }
  return real;
}

export async function GET(request: Request) {
  const denied = await authorizeRequest(request, 'scans:run');
  if (denied) return denied;

  try {
    const { searchParams } = new URL(request.url);
    const targetPath = resolveAuditPath(searchParams.get('path') || '.');
    if (!targetPath) {
      return NextResponse.json(
        { success: false, error: 'path must be a directory inside the audit root', findings: [] },
        { status: 400 }
      );
    }
    const sarif = searchParams.get('sarif') === 'true';

    const result = await runPipelineAudit(targetPath, { failOn: 'HIGH' });

    if (sarif) {
      const sarifReport = generateSarifReport(result.findings);
      return NextResponse.json(sarifReport);
    }

    return NextResponse.json({
      success: true,
      result
    });
  } catch (err: unknown) {
    return NextResponse.json(
      {
        success: false,
        error: publicErrorMessage(err),
        findings: []
      },
      { status: 500 }
    );
  }
}

export async function POST(request: Request) {
  const denied = await authorizeRequest(request, 'scans:run');
  if (denied) return denied;

  try {
    // CDE-16: streaming byte cap (chunked bodies bypass declared length).
    const parsed = await readJsonBodyWithLimit(request, 65536);
    if (parsed.response) return parsed.response;
    const body = (parsed.body ?? {}) as Record<string, unknown>;

    const { targetPath: rawTarget = '.', failOn = 'HIGH' } = body ?? {};
    if (!FAIL_ON_LEVELS.has(String(failOn).toUpperCase())) {
      return NextResponse.json({ success: false, error: 'Invalid failOn level' }, { status: 400 });
    }
    const targetPath = resolveAuditPath(rawTarget);
    if (!targetPath) {
      return NextResponse.json(
        { success: false, error: 'targetPath must be a directory inside the audit root' },
        { status: 400 }
      );
    }

    const result = await runPipelineAudit(targetPath, { failOn: String(failOn).toUpperCase() });
    const sarif = generateSarifReport(result.findings);

    return NextResponse.json({
      success: true,
      result,
      sarif
    });
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}
