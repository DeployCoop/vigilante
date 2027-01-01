import { NextRequest, NextResponse } from 'next/server';
import { readJsonBodyWithLimit } from '@/lib/request-body';
import {
  initCtfWorkspace,
  generateSignedWriteup,
  sealSolveEvidence
} from 'vigilante_lib/engine/ctf-client.js';
import { CHALLENGE_TEMPLATES } from 'vigilante_lib/engine/kctf.js';
import { resolvePathInside } from 'vigilante_lib/engine/config.js';
import { authorizeRequest } from '@/lib/authz';
import { publicErrorMessage } from '@/lib/envelope';

export const dynamic = 'force-dynamic';

export async function POST(req: NextRequest) {
  // All three actions (init/writeup/seal) write into the web checkout:
  // they are management actions, not reads. Viewers must not be able
  // to write workspace files.
  const denied = await authorizeRequest(req, 'ctf:manage');
  if (denied) return denied;

  try {
    const parsedBody = await readJsonBodyWithLimit(req, 64 * 1024, { allowInvalidJson: true });
    if (parsedBody.response) return parsedBody.response;
    const body = (parsedBody.body ?? {}) as Record<string, unknown>;
    const action = body.action || 'init';
    const baseDir = process.cwd();

    if (action === 'init') {
      const {
        targetDir = './ctf-workspace',
        tournamentTitle = 'Vigilante Cyber Range Tournament',
        tournamentUrl = 'https://ctf.vigilante.local',
        teamToken = null,
        teamName = 'Team Unknown'
      } = body;

      let safeTargetDir: string;
      try {
        safeTargetDir = resolvePathInside(baseDir, String(targetDir));
      } catch {
        return NextResponse.json(
          { success: false, error: 'Path traversal: targetDir must reside within workspace root' },
          { status: 400 }
        );
      }

      const result = await initCtfWorkspace({
        targetDir: safeTargetDir,
        tournamentTitle: typeof tournamentTitle === 'string' ? tournamentTitle : 'Vigilante Cyber Range Tournament',
        tournamentUrl: typeof tournamentUrl === 'string' ? tournamentUrl : 'https://ctf.vigilante.local',
        teamToken: typeof teamToken === 'string' ? teamToken : null,
        teamName: typeof teamName === 'string' ? teamName : 'Team Unknown',
        challenges: CHALLENGE_TEMPLATES
      });

      return NextResponse.json({
        success: true,
        action: 'init',
        ...result
      });
    }

    if (action === 'writeup') {
      const {
        challengeId,
        challengeName,
        category,
        author,
        teamName,
        vulnerabilityDescription,
        exploitScript,
        flag,
        outputDir
      } = body;

      if (!challengeId) {
        return NextResponse.json(
          { success: false, error: 'challengeId is required for writeup generation' },
          { status: 400 }
        );
      }

      let safeOutputDir = outputDir;
      if (outputDir) {
        try {
          safeOutputDir = resolvePathInside(baseDir, String(outputDir));
        } catch {
          return NextResponse.json(
            { success: false, error: 'Path traversal: outputDir must reside within workspace root' },
            { status: 400 }
          );
        }
      }

      const str = (v: unknown) => (typeof v === 'string' ? v : '');
      const result = await generateSignedWriteup({
        challengeId: str(challengeId),
        challengeName: str(challengeName),
        category: str(category),
        author: str(author),
        teamName: str(teamName),
        vulnerabilityDescription: str(vulnerabilityDescription),
        exploitScript: str(exploitScript),
        flag: str(flag),
        outputDir: typeof safeOutputDir === 'string' ? safeOutputDir : undefined
      });

      return NextResponse.json({
        success: true,
        action: 'writeup',
        ...result
      });
    }

    if (action === 'seal') {
      const {
        teamId = 'web-player',
        challengeId,
        flag,
        solveScriptContent,
        writeupContent,
        sessionCastContent,
        outputDir
      } = body;

      if (!challengeId || !flag) {
        return NextResponse.json(
          { success: false, error: 'challengeId and flag are required to seal evidence' },
          { status: 400 }
        );
      }

      let safeOutputDir = outputDir;
      if (outputDir) {
        try {
          safeOutputDir = resolvePathInside(baseDir, String(outputDir));
        } catch {
          return NextResponse.json(
            { success: false, error: 'Path traversal: outputDir must reside within workspace root' },
            { status: 400 }
          );
        }
      }

      const str = (v: unknown) => (typeof v === 'string' ? v : '');
      const result = await sealSolveEvidence({
        teamId: str(teamId) || 'web-player',
        challengeId: str(challengeId),
        flag: str(flag),
        solveScriptContent: str(solveScriptContent),
        writeupContent: str(writeupContent),
        sessionCastContent: str(sessionCastContent),
        outputDir: typeof safeOutputDir === 'string' ? safeOutputDir : undefined
      });

      return NextResponse.json({
        success: true,
        action: 'seal',
        ...result
      });
    }

    return NextResponse.json(
      { success: false, error: `Unsupported workspace action: '${action}'` },
      { status: 400 }
    );
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}
