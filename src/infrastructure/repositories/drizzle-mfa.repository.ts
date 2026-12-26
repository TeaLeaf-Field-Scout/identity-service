import { Inject, Injectable } from '@nestjs/common';
import { and, eq, gt, gte, isNull, sql } from 'drizzle-orm';
import type {
  MfaStore,
  MfaTransaction,
} from '../../application/ports/mfa.port';
import { DATABASE, type Database } from '../database/database.provider';
import { users } from '../database/schema';
import {
  userMfaTotp,
  mfaAttempts,
  mfaEnrollmentGrants,
  mfaRecoveryCodes,
  mfaRateLimits,
  mfaAuditEvents,
} from '../database/schema/mfa.schema';

@Injectable()
export class DrizzleMfaRepository implements MfaStore {
  constructor(@Inject(DATABASE) private readonly db: Database) {}

  async userForAttempt(digest: string) {
    const [row] = await this.db
      .select({ id: mfaAttempts.userId })
      .from(mfaAttempts)
      .where(eq(mfaAttempts.digest, digest));
    return row?.id;
  }

  async currentVersion(userId: string) {
    const [row] = await this.db
      .select({ version: userMfaTotp.version })
      .from(userMfaTotp)
      .where(
        and(
          eq(userMfaTotp.userId, userId),
          sql`${userMfaTotp.secret} is not null`,
        ),
      );
    return row?.version;
  }

  withAdministrator<T>(
    id: string,
    operation: (transaction: MfaTransaction) => Promise<T>,
  ) {
    return this.db.transaction(async (tx) => {
      await tx.execute(
        sql`select pg_advisory_xact_lock(hashtextextended(${id}::text, 714302))`,
      );
      const [user] = await tx
        .select({
          id: users.id,
          companyUserId: users.companyUserId,
          fullName: users.fullName,
          role: users.role,
          authorizationVersion: users.authorizationVersion,
        })
        .from(users)
        .where(
          and(
            eq(users.id, id),
            eq(users.isActive, true),
            eq(users.role, 'ADMINISTRATOR'),
          ),
        )
        .for('share');
      if (!user) return;

      const { authorizationVersion, ...profile } = user;
      return operation({
        authorizationVersion,
        user: profile,
        async factor() {
          const [factor] = await tx
            .select()
            .from(userMfaTotp)
            .where(eq(userMfaTotp.userId, id));
          return factor ?? { version: 0, secret: null, lastStep: null };
        },
        async setFactor(factor) {
          const values = { ...factor, updatedAt: new Date() };
          await tx
            .insert(userMfaTotp)
            .values({ userId: id, ...values })
            .onConflictDoUpdate({ target: userMfaTotp.userId, set: values });
        },
        async attempt(digest) {
          const [attempt] = await tx
            .select()
            .from(mfaAttempts)
            .where(
              and(eq(mfaAttempts.digest, digest), eq(mfaAttempts.userId, id)),
            );
          if (attempt?.purpose === 'login' || attempt?.purpose === 'enrollment')
            return { ...attempt, purpose: attempt.purpose };
        },
        async createAttempt(digest, purpose, version, expiresAt) {
          await tx
            .insert(mfaAttempts)
            .values({ digest, userId: id, purpose, version, expiresAt });
        },
        async saveAttempt(digest, change) {
          await tx
            .update(mfaAttempts)
            .set(change)
            .where(
              and(eq(mfaAttempts.digest, digest), eq(mfaAttempts.userId, id)),
            );
        },
        async consumeGrant(digest, purpose, now) {
          const rows = await tx
            .update(mfaEnrollmentGrants)
            .set({ consumedAt: now })
            .where(
              and(
                eq(mfaEnrollmentGrants.digest, digest),
                eq(mfaEnrollmentGrants.userId, id),
                eq(mfaEnrollmentGrants.purpose, purpose),
                isNull(mfaEnrollmentGrants.consumedAt),
                gt(mfaEnrollmentGrants.expiresAt, now),
              ),
            )
            .returning({ digest: mfaEnrollmentGrants.digest });
          return rows.length === 1;
        },
        async consumeRecovery(digest, version, now) {
          const rows = await tx
            .update(mfaRecoveryCodes)
            .set({ consumedAt: now })
            .where(
              and(
                eq(mfaRecoveryCodes.digest, digest),
                eq(mfaRecoveryCodes.userId, id),
                eq(mfaRecoveryCodes.version, version),
                isNull(mfaRecoveryCodes.consumedAt),
              ),
            )
            .returning({ digest: mfaRecoveryCodes.digest });
          return rows.length === 1;
        },
        async addRecoveryCodes(digests, version) {
          await tx
            .insert(mfaRecoveryCodes)
            .values(digests.map((digest) => ({ digest, userId: id, version })));
        },
        async failures(purpose, since) {
          const [row] = await tx
            .select({ failures: mfaRateLimits.failures })
            .from(mfaRateLimits)
            .where(
              and(
                eq(mfaRateLimits.userId, id),
                eq(mfaRateLimits.purpose, purpose),
                gte(mfaRateLimits.windowStart, since),
              ),
            );
          return row?.failures ?? 0;
        },
        async recordFailures(purpose, failures, now) {
          await tx
            .insert(mfaRateLimits)
            .values({ userId: id, purpose, windowStart: now, failures })
            .onConflictDoUpdate({
              target: [mfaRateLimits.userId, mfaRateLimits.purpose],
              set: {
                failures,
                ...(failures === 1 ? { windowStart: now } : {}),
              },
            });
        },
        async audit(event, sessionId) {
          await tx.insert(mfaAuditEvents).values({ id: sessionId, userId: id, event });
        },
      });
    });
  }
}
