import { NextResponse } from 'next/server';
import { z } from 'zod';
import {
  listArtexCampaigns,
  listArtexProjects,
  createArtexCampaign
} from 'vigilante_lib/engine/artex.js';
import { authorizeRequest } from '@/lib/authz';
import { publicErrorMessage } from '@/lib/envelope';
import { readJsonBodyWithLimit } from '@/lib/request-body';

export const dynamic = 'force-dynamic';

const CreateCampaignSchema = z.object({
  name: z.string().min(1).max(200),
  target: z.string().min(1).max(512),
  scope: z.array(z.string().min(1).max(512)).max(64).optional(),
  denyRules: z.array(z.string().min(1).max(512)).max(64).optional(),
  approvalMode: z.enum(['human-in-the-loop', 'auto']).optional(),
  maxTurns: z.number().int().min(1).max(200).optional(),
  llmProvider: z.string().regex(/^[a-z0-9][a-z0-9._-]{0,63}$/).optional(),
  llmModel: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/).optional()
});

export async function GET(req: Request) {
  const denied = await authorizeRequest(req, 'scans:read', { moduleId: 'artex' });
  if (denied) return denied;

  try {
    const [campaignsRes, projectsRes] = await Promise.all([
      listArtexCampaigns().catch((err) => ({ campaigns: [], total: 0, error: publicErrorMessage(err) })),
      listArtexProjects().catch((err) => ({ projects: [], total: 0, error: publicErrorMessage(err) }))
    ]);

    const errors = {
      ...('error' in campaignsRes && campaignsRes.error ? { campaigns: campaignsRes.error } : {}),
      ...('error' in projectsRes && projectsRes.error ? { projects: projectsRes.error } : {})
    };
    const partial = Object.keys(errors).length > 0;
    // Upstream failure is never success:true with empty lists (V06).
    return NextResponse.json(
      {
        success: !partial,
        partial,
        ...(partial ? { errors, error: 'ARTEX upstream request failed' } : {}),
        campaigns: campaignsRes.campaigns,
        projects: projectsRes.projects
      },
      { status: partial && errors.campaigns && errors.projects ? 502 : 200 }
    );
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}

export async function POST(req: Request) {
  // Dedicated permission (V01): scans:run is held by webhook/operator and
  // must not launch autonomous pentests. Auto mode needs artex:auto too.
  const denied = await authorizeRequest(req, 'artex:run', { moduleId: 'artex' });
  if (denied) return denied;

  try {
    // CDE-16: streaming byte cap (chunked bodies bypass declared length).
    const parsed = await readJsonBodyWithLimit(req, 65536);
    if (parsed.response) return parsed.response;
    const body = (parsed.body ?? {}) as Record<string, unknown>;
    if (body?.approvalMode === 'auto') {
      const autoDenied = await authorizeRequest(req, 'artex:auto', { moduleId: 'artex' });
      if (autoDenied) return autoDenied;
    }
    const campaignParsed = CreateCampaignSchema.safeParse(body);
    if (!campaignParsed.success) {
      return NextResponse.json(
        { success: false, error: 'Invalid campaign parameters', issues: campaignParsed.error.issues },
        { status: 400 }
      );
    }

    const campaign = await createArtexCampaign(campaignParsed.data);
    return NextResponse.json({ success: true, campaign }, { status: 201 });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : '';
    const isValidation = message.startsWith('ARTEX ');
    return NextResponse.json(
      { success: false, error: isValidation ? message : publicErrorMessage(err) },
      { status: isValidation ? 400 : 500 }
    );
  }
}
