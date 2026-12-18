import { Inject, Injectable } from '@nestjs/common';
import { and, eq, gt, isNull, or, sql, inArray } from 'drizzle-orm';
import { DATABASE, type Database } from '../database/database.provider';
import {
  users as u,
  sessions as s,
  assignments as a,
  scopedGrants as g,
  accountPermissions as m,
} from '../database/schema';
import type {
  AccessStore,
  Principal,
} from '../../application/ports/access.port';
import { reviewKeys, manageUsers } from '../../domain/permissions';
@Injectable()
export class DrizzleAccessRepository implements AccessStore {
  constructor(@Inject(DATABASE) private readonly db: Database) {}
  context(principal: Principal) {
    return this.db.transaction(
      async (tx) => {
        const [session] = await tx
          .select({
            role: u.role,
            authorizationVersion: u.authorizationVersion,
            expiresAt: s.expiresAt,
          })
          .from(u)
          .innerJoin(s, eq(s.userId, u.id))
          .where(
            and(
              eq(u.id, principal.userId),
              eq(s.id, principal.sessionId),
              eq(s.version, u.authorizationVersion),
              eq(s.role, u.role),
              eq(u.isActive, true),
              gt(s.expiresAt, sql`now()`),
              isNull(s.revokedAt),
            ),
          );
        if (!session) return;
        const grants =
          session.role === 'SUPERVISOR'
            ? await tx
                .select({
                  permission: g.permission,
                  estateId: a.estateId,
                  divisionId: a.divisionId,
                  expiresAt: g.expiresAt,
                  revokedAt: g.revokedAt,
                })
                .from(a)
                .innerJoin(g, eq(a.id, g.assignmentId))
                .where(
                  and(
                    eq(a.userId, principal.userId),
                    isNull(a.revokedAt),
                    isNull(g.revokedAt),
                    inArray(g.permission, [...reviewKeys]),
                    or(isNull(g.expiresAt), gt(g.expiresAt, sql`now()`)),
                  ),
                )
            : [];
        const permissions =
          session.role === 'ADMINISTRATOR'
            ? await tx
                .selectDistinct({ permission: m.permission })
                .from(m)
                .where(
                  and(
                    eq(m.userId, principal.userId),
                    eq(m.permission, manageUsers),
                    isNull(m.revokedAt),
                  ),
                )
            : [];
        return {
          ...principal,
          ...session,
          grants,
          permissions: permissions.map((row) => row.permission),
        };
      },
      { isolationLevel: 'repeatable read', accessMode: 'read only' },
    );
  }
}
