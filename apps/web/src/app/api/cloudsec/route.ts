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
    const scored = calculateCloudRiskScore([...idFindings, ...storageFindings]);
    // CDE-12: empty inventory is "not audited", not CLEAN. The engine
    // scores zero findings as tier CLEAN; with no inventory wired that
    // headline must read UNKNOWN until real workloads/buckets exist.
    const inventoryEmpty = mockWorkloads.length === 0 && mockBuckets.length === 0;
    const risk = inventoryEmpty ? { ...scored, tier: 'UNKNOWN' } : scored;

    return NextResponse.json({
      success: true,
      synthetic: false,
      dataSource: inventoryEmpty ? 'none' : 'inventory',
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
