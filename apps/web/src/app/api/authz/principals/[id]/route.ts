import { NextResponse } from 'next/server';
import { readJsonBodyWithLimit } from '@/lib/request-body';
import {
  updatePrincipal,
  removePrincipal,
  ROLES
} from 'vigilante_lib/engine/authz.js';
import { authorizeRequest } from '@/lib/authz';
import { apiError, routeError } from '@/lib/route-error';

export const dynamic = 'force-dynamic';

type Ctx = { params: { id: string } | Promise<{ id: string }> };

export async function PATCH(req: Request, { params }: Ctx) {
  const denied = await authorizeRequest(req, 'users:manage_permissions');
  if (denied) return denied;

  const resolvedParams = await params;
  const id = resolvedParams.id;

  const parsedBody = await readJsonBodyWithLimit(req, 64 * 1024, { allowInvalidJson: true });
    if (parsedBody.response) return parsedBody.response;
    const body = (parsedBody.body ?? {}) as Record<string, unknown>;
  if (body.role && !ROLES.includes(body.role as string)) {
    return apiError(400, `role must be one of: ${ROLES.join(', ')}`);
  }

  try {
    const updated = await updatePrincipal(id, {
      name: typeof body.name === 'string' && body.name.trim() ? body.name.trim() : undefined,
      role: body.role as string | undefined,
      disabled: typeof body.disabled === 'boolean' ? body.disabled : undefined,
      oidcSubject: body.oidcSubject !== undefined ? (body.oidcSubject as string | null) : undefined,
      ldapUid: body.ldapUid !== undefined ? (body.ldapUid as string | null) : undefined,
      // AB-7: explicit owner opt-in for LDAP group->role sync.
      ldapManagedRole: typeof body.ldapManagedRole === 'boolean' ? body.ldapManagedRole : undefined,
      grants: Array.isArray(body.grants) ? (body.grants as string[]) : undefined,
      revocations: Array.isArray(body.revocations) ? (body.revocations as string[]) : undefined
    });

    return NextResponse.json({ success: true, principal: updated });
  } catch (err) {
    return routeError(err, { route: 'PATCH /api/authz/principals/[id]', status: 400 });
  }
}

export async function DELETE(req: Request, { params }: Ctx) {
  const denied = await authorizeRequest(req, 'users:manage_permissions');
  if (denied) return denied;

  const resolvedParams = await params;
  const id = resolvedParams.id;

  try {
    await removePrincipal(id);
    return NextResponse.json({ success: true, id });
  } catch (err) {
    return routeError(err, { route: 'DELETE /api/authz/principals/[id]', status: 400 });
  }
}
