import { pairKey, resolveAssignments } from './organization-pairs';
import { Inject, Injectable } from '@nestjs/common';
import { DatabaseError } from 'pg';
import {
  DrizzleQueryError,
  and,
  eq,
  gt,
  isNull,
  sql,
  inArray,
  or,
} from 'drizzle-orm';
import { DATABASE, type Database } from '../database/database.provider';
import {
  users as u,
  sessions as s,
  accountPermissions as m,
  passwordProofs,
  managementEvents as events,
  scopedGrants as g,
  assignments as a,
} from '../database/schema';
import {
  creationPermissions,
  eligibleV1,
  manageUsers,
  reviewKeys,
} from '../../domain/permissions';
import {
  businessId,
  transitionAllowed,
  type NewAccount,
  type Target,
} from '../../domain/accounts';
import {
  Denied,
  Conflict,
  type AccountsStore,
  type ReviewGrant,
} from '../../application/ports/accounts.port';
import type { Principal } from '../../application/ports/access.port';
import type { Proof } from '../../application/ports/password-store.port';
type Tx = Parameters<Parameters<Database['transaction']>[0]>[0];
@Injectable()
export class DrizzleAccountsRepository implements AccountsStore {
  constructor(@Inject(DATABASE) private readonly db: Database) {}
  private async authorize(tx: Tx, actor: Principal) {
    if (!eligibleV1('Identity', 'ADMINISTRATOR', manageUsers))
      throw new Denied();
    const [row] = await tx
      .select({ id: u.id })
      .from(u)
      .innerJoin(s, eq(s.userId, u.id))
      .innerJoin(m, eq(m.userId, u.id))
      .where(
        and(
          eq(u.id, actor.userId),
          eq(u.role, 'ADMINISTRATOR'),
          eq(u.isActive, true),
          eq(s.role, u.role),
          eq(s.version, u.authorizationVersion),
          eq(s.id, actor.sessionId),
          gt(s.expiresAt, sql`clock_timestamp()`),
          isNull(s.revokedAt),
          eq(m.permission, manageUsers),
          isNull(m.revokedAt),
        ),
      )
      .for('share', { of: [u, s] });
    if (!row) throw new Denied();
  }
  review(
    actor: Principal,
    id: string,
    update?: { version: number; grants: ReviewGrant[] },
  ) {
    return this.db.transaction(async (tx) => {
      await this.authorize(tx, actor);
      if (id.toLowerCase() === actor.userId.toLowerCase()) throw new Denied();
      const [user] = await tx
        .select({
          version: u.authorizationVersion,
          role: u.role,
          active: u.isActive,
        })
        .from(u)
        .where(eq(u.id, id))
        .for('update');
      if (!user || user.role !== 'SUPERVISOR') throw new Conflict();
      if (update) {
        if (
          update.grants.some(
            (item) => !eligibleV1('Review', user.role, item.permission),
          ) ||
          update.version !== user.version ||
          (!user.active && update.grants.length)
        )
          throw new Conflict();
        const memberships = await resolveAssignments(tx, id, update.grants);
        const previous = tx
          .select({ id: a.id })
          .from(a)
          .where(and(eq(a.userId, id), isNull(a.revokedAt)));
        await tx
          .update(g)
          .set({ revokedAt: sql`now()` })
          .where(
            and(
              inArray(g.assignmentId, previous),
              inArray(g.permission, [...reviewKeys]),
              isNull(g.revokedAt),
            ),
          );
        const seen = new Set<string>();
        for (const item of update.grants) {
          const key = [item.permission, item.estateId, item.divisionId]
            .join(':')
            .toLowerCase();
          const expiresAt = item.expiresAt ? new Date(item.expiresAt) : null;
          if (
            seen.has(key) ||
            (expiresAt && !(expiresAt.getTime() > Date.now()))
          )
            throw new Conflict();
          seen.add(key);
          const assignmentId = memberships.get(pairKey(item));
          if (!assignmentId) throw new Conflict();
          await tx.insert(g).values({
            assignmentId,
            permission: item.permission,
            expiresAt,
          });
        }
        await tx.insert(events).values({
          userId: id,
          actorId: actor.userId,
          event: 'review_grants',
        });
      }
      const [current] = await tx
        .select({ version: u.authorizationVersion })
        .from(u)
        .where(eq(u.id, id));
      const grants = await tx
        .select({
          estateId: a.estateId,
          divisionId: a.divisionId,
          permission: g.permission,
          expiresAt: g.expiresAt,
        })
        .from(a)
        .innerJoin(g, eq(g.assignmentId, a.id))
        .where(
          and(
            eq(a.userId, id),
            isNull(a.revokedAt),
            isNull(g.revokedAt),
            inArray(g.permission, [...reviewKeys]),
            or(isNull(g.expiresAt), gt(g.expiresAt, sql`now()`)),
          ),
        );
      return { ...current, grants };
    });
  }
  create(
    actor: Principal,
    account: NewAccount,
    passwordHash: string,
    proof: Proof,
  ) {
    return this.db.transaction(async (tx) => {
      await this.authorize(tx, actor);
      for (;;) {
        const result = await tx.execute<{ n: string }>(
          sql`select nextval('public.company_user_numbers')::text as n`,
        );
        const companyUserId = businessId('USR', result.rows[0].n);
        const provision =
          creationPermissions[account.role].includes(manageUsers);
        const insert = provision
          ? tx
              .execute<{ id: string; version: number }>(
                sql`select id,version from public.create_managing_administrator(
                ${actor.userId},${actor.sessionId},${companyUserId},${account.fullName},
                ${account.email},${passwordHash})`,
              )
              .then((result) => result.rows)
          : tx
              .insert(u)
              .values({
                fullName: account.fullName,
                email: account.email,
                role: account.role,
                passwordHash,
                companyUserId,
                isActive: false,
                inactiveReason: 'pending',
              })
              .onConflictDoNothing({ target: u.companyUserId })
              .returning({ id: u.id, version: u.authorizationVersion });
        const [user] = await insert.catch((error: unknown) => {
          const cause =
            error instanceof DrizzleQueryError ? error.cause : error;
          if (
            provision &&
            cause instanceof DatabaseError &&
            cause.code === '42501'
          )
            throw new Denied();
          if (
            cause instanceof DatabaseError &&
            cause.code === '23505' &&
            cause.constraint === 'users_normalized_email_unique'
          )
            throw new Conflict();
          throw error;
        });
        if (!user) continue;
        await tx.insert(passwordProofs).values({
          ...proof,
          userId: user.id,
          version: user.version,
          purpose: 'activation',
        });
        await tx
          .insert(events)
          .values({ userId: user.id, actorId: actor.userId, event: 'create' });
        return { id: user.id, companyUserId };
      }
    });
  }
  cancelPending(actor: Principal, id: string) {
    return this.db.transaction(async (tx) => {
      await this.authorize(tx, actor);
      const [user] = await tx
        .select({ active: u.isActive, reason: u.inactiveReason })
        .from(u)
        .where(eq(u.id, id))
        .for('update');
      if (!user || user.active || user.reason !== 'pending')
        throw new Conflict();
      await tx
        .update(passwordProofs)
        .set({ consumedAt: sql`clock_timestamp()` })
        .where(
          and(eq(passwordProofs.userId, id), isNull(passwordProofs.consumedAt)),
        );
      await tx.insert(events).values({
        userId: id,
        actorId: actor.userId,
        event: 'activation_delivery_failed',
      });
      await tx
        .update(u)
        .set({
          isActive: false,
          inactiveReason: 'deactivated',
          authorizationVersion: sql`${u.authorizationVersion}+1`,
          updatedAt: sql`clock_timestamp()`,
        })
        .where(eq(u.id, id));
    });
  }
  transition(actor: Principal, id: string, target: Target) {
    return this.db
      .transaction(async (tx) => {
        if (actor.userId.toLowerCase() === id.toLowerCase()) throw new Denied();
        // Serialize reciprocal changes before validating the surviving manager.
        await tx
          .select({ id: u.id })
          .from(u)
          .where(inArray(u.id, [actor.userId, id]))
          .orderBy(u.id)
          .for('update');
        await this.authorize(tx, actor);
        const [row] = await tx
          .select({ active: u.isActive, reason: u.inactiveReason })
          .from(u)
          .where(eq(u.id, id))
          .for('update');
        if (!row || !transitionAllowed(row.active, row.reason, target))
          throw new Conflict();
        await tx
          .insert(events)
          .values({ userId: id, actorId: actor.userId, event: target });
        await tx
          .update(u)
          .set({
            isActive: target === 'active',
            inactiveReason: target === 'active' ? null : target,
            updatedAt: sql`now()`,
            authorizationVersion: sql`${u.authorizationVersion}+1`,
          })
          .where(eq(u.id, id));
      })
      .catch((error: unknown) => {
        const cause = error instanceof DrizzleQueryError ? error.cause : error;
        if (
          cause instanceof DatabaseError &&
          cause.code === '23514' &&
          cause.constraint === 'unresolved_activation_failure'
        )
          throw new Conflict();
        throw error;
      });
  }
  revoke(actor: Principal, id: string) {
    return this.db.transaction(async (tx) => {
      await this.authorize(tx, actor);
      if (!(await tx.select({ id: u.id }).from(u).where(eq(u.id, id))).length)
        throw new Conflict();
      await tx
        .insert(events)
        .values({ userId: id, actorId: actor.userId, event: 'revoke' });
      await tx
        .update(s)
        .set({ revokedAt: sql`now()` })
        .where(and(eq(s.userId, id), isNull(s.revokedAt)));
    });
  }
}
