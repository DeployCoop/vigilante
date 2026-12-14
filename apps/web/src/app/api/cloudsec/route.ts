import { NextResponse } from 'next/server';
import {
  auditWorkloadIdentity,
  auditCloudStorageExposure,
  calculateCloudRiskScore
} from 'vigilante_lib/engine/cloudsec.js';
import { authorizeRequest } from '@/lib/authz';
import { publicErrorMessage } from '@/lib/envelope';

export const dynamic = 'force-dynamic';

export async function GET(req: Request) {
  const denied = await authorizeRequest(req, 'telemetry:read');
  if (denied) return denied;

  try {
    // V35: no mock workloads/buckets scored as real findings (a public
    // prod-db-dumps bucket + AdministratorAccess role were previously
    // returned unflagged). Empty until real cloud inventory is wired.
    const mockWorkloads: unknown[] = [];
    const mockBuckets: unknown[] = [];

    const idFindings = auditWorkloadIdentity(mockWorkloads);
    const storageFindings = auditCloudStorageExposure(mockBuckets);
    const risk = calculateCloudRiskScore([...idFindings, ...storageFindings]);

    return NextResponse.json({
      success: true,
      synthetic: false,
      risk,
      idFindings,
      storageFindings,
      workloadsCount: mockWorkloads.length,
      bucketsCount: mockBuckets.length
    });
  } catch (err: unknown) {
    return NextResponse.json(
      {
        success: false,
        error: publicErrorMessage(err)
      },
      { status: 500 }
    );
  }
}
