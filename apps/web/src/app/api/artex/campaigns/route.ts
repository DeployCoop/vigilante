import { NextResponse } from 'next/server';
import { z } from 'zod';
import {
  listArtexCampaigns,
  listArtexProjects,
  createArtexCampaign
} from 'vigilante_lib/engine/artex.js';
import { authorizeRequest } from '@/lib/authz';
import { publicErrorMessage } from '@/lib/envelope';

export const dynamic = 'force-dynamic';

const CreateCampaignSchema = z.object({
  name: z.string().min(1).max(200),
  target: z.string().min(1).max(512),
  scope: z.array(z.string().min(1).max(512)).optional(),
  denyRules: z.array(z.string().min(1).max(512)).optional(),
  approvalMode: z.enum(['human-in-the-loop', 'auto']).optional(),
  maxTurns: z.number().int().min(1).max(200).optional(),
  llmProvider: z.string().min(1).max(64).optional(),
  llmModel: z.string().min(1).max(128).optional()
});

export async function GET(req: Request) {
  const denied = await authorizeRequest(req, 'scans:read');
  if (denied) return denied;

  try {
    const [campaignsRes, projectsRes] = await Promise.all([
      listArtexCampaigns().catch((err) => ({ campaigns: [], total: 0, error: publicErrorMessage(err) })),
      listArtexProjects().catch((err) => ({ projects: [], total: 0, error: publicErrorMessage(err) }))
    ]);

    return NextResponse.json({
      success: true,
      campaigns: campaignsRes.campaigns,
      projects: projectsRes.projects
    });
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}

export async function POST(req: Request) {
  const denied = await authorizeRequest(req, 'scans:run');
  if (denied) return denied;

  try {
    const body = await req.json();
    const parsed = CreateCampaignSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { success: false, error: 'Invalid campaign parameters', issues: parsed.error.issues },
        { status: 400 }
      );
    }

    const campaign = await createArtexCampaign(parsed.data);
    return NextResponse.json({ success: true, campaign }, { status: 201 });
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}
