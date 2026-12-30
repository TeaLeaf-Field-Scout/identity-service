import { SecurityNotices } from '../delivery/security-notices';
import { Inject, Injectable } from '@nestjs/common';
import { timingSafeEqual } from 'node:crypto';
import { and, eq, gt, isNull, lt, sql } from 'drizzle-orm';
import type {
  PasswordStore,
  Proof,
} from '../../application/ports/password-store.port';
import { DATABASE, type Database } from '../database/database.provider';
import {
  users as u,
  passwordProofs as p,
  sessions as s,
  securityEvents,
} from '../database/schema';
const valid = (digest: string, purpose: 'activation' | 'otp' | 'reset') =>
  and(
    eq(p.digest, digest),
    eq(p.purpose, purpose),
    eq(p.version, u.authorizationVersion),
    isNull(p.consumedAt),
    lt(p.attempts, 5),
    gt(p.expiresAt, sql`clock_timestamp()`),
    purpose === 'activation'
      ? and(eq(u.isActive, false), eq(u.inactiveReason, 'pending'))
      : eq(u.isActive, true),
  );
@Injectable()
export class DrizzlePasswordRepository implements PasswordStore {
  constructor(
    @Inject(DATABASE) private readonly db: Database,
    private readonly notices: SecurityNotices,
  ) {}
  request(company: string, proof: Proof, codeDigest: string) {
    return this.db.transaction(async (tx) => {
      const [user] = await tx
        .select({
          userId: u.id,
          version: u.authorizationVersion,
          email: u.email,
        })
        .from(u)
        .where(and(eq(u.companyUserId, company), eq(u.isActive, true)))
        .for('update');
      if (!user?.email) return;
      await tx
        .update(p)
        .set({ consumedAt: sql`now()` })
        .where(
          and(
            eq(p.userId, user.userId),
            eq(p.purpose, 'otp'),
            isNull(p.consumedAt),
          ),
        );
      await tx.insert(p).values({
        ...proof,
        userId: user.userId,
        version: user.version,
        purpose: 'otp',
        codeDigest,
      });
      return { userId: user.userId, email: user.email };
    });
  }
  exchange(digest: string, codeDigest: string, reset: Proof) {
    return this.db.transaction(async (tx) => {
      const [row] = await tx
        .select({ userId: p.userId, version: p.version, code: p.codeDigest })
        .from(u)
        .innerJoin(p, eq(u.id, p.userId))
        .where(valid(digest, 'otp'))
        .for('update');
      if (!row?.code) return false;
      const success = timingSafeEqual(
        Buffer.from(row.code),
        Buffer.from(codeDigest),
      );
      await tx
        .update(p)
        .set({
          attempts: sql`${p.attempts}+1`,
          consumedAt: success ? sql`now()` : null,
        })
        .where(eq(p.digest, digest));
      if (success)
        await tx.insert(p).values({
          ...reset,
          userId: row.userId,
          version: row.version,
          purpose: 'reset',
        });
      return success;
    });
  }
  inspect(digest: string) {
    return this.db.transaction(async (tx) => {
      const [row] = await tx
        .select({
          userId: u.id,
          companyUserId: u.companyUserId,
          fullName: u.fullName,
          role: u.role,
        })
        .from(u)
        .innerJoin(p, eq(p.userId, u.id))
        .where(valid(digest, 'activation'))
        .for('update');
      if (!row) return;
      await tx
        .update(p)
        .set({ attempts: sql`${p.attempts}+1` })
        .where(eq(p.digest, digest));
      return {
        userId: row.userId,
        companyUserId: row.companyUserId,
        fullName: row.fullName,
        requiresMfaEnrollment: row.role === 'ADMINISTRATOR',
      };
    });
  }
  async replace(
    passwordHash: string,
    authority: Parameters<PasswordStore['replace']>[1],
  ) {
    const changed = await this.db.transaction(async (tx) => {
      const [subject] =
        authority.purpose === 'change'
          ? await tx
              .select({ id: u.id })
              .from(u)
              .innerJoin(s, eq(s.userId, u.id))
              .where(
                and(
                  eq(u.id, authority.userId),
                  eq(u.isActive, true),
                  eq(s.id, authority.sessionId),
                  eq(s.version, authority.version),
                  eq(u.authorizationVersion, authority.version),
                  isNull(s.revokedAt),
                  gt(s.expiresAt, sql`clock_timestamp()`),
                ),
              )
              .for('update')
          : await tx
              .select({ id: u.id })
              .from(u)
              .innerJoin(p, eq(p.userId, u.id))
              .where(valid(authority.digest, authority.purpose))
              .for('update');
      if (!subject) return false;
      await tx
        .update(u)
        .set({
          passwordHash,
          isActive: true,
          inactiveReason: null,
          updatedAt: sql`now()`,
        })
        .where(eq(u.id, subject.id));
      await tx
        .update(p)
        .set({ consumedAt: sql`now()` })
        .where(and(eq(p.userId, subject.id), isNull(p.consumedAt)));
      await tx
        .insert(securityEvents)
        .values({ userId: subject.id, event: 'password_changed' });
      return subject.id;
    });
    if (!changed) return false;
    await this.notices.committed(
      changed,
      authority.purpose === 'activation'
        ? 'account_activated'
        : 'password_changed',
    );
    return true;
  }
}
