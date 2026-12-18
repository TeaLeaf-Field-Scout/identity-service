import { Inject, Injectable } from '@nestjs/common';
import { and, eq, gt, isNull, sql } from 'drizzle-orm';
import type {
  SessionKey,
  SessionStore,
} from '../../application/ports/session.port';
import type { PublicUser } from '../../domain/entities/user.entity';
import { DATABASE, type Database } from '../database/database.provider';
import { securityEvents, users, sessions as s } from '../database/schema';
const valid = (owner: string) =>
  and(
    eq(s.userId, owner),
    eq(users.isActive, true),
    eq(users.authorizationVersion, s.version),
    eq(users.role, s.role),
    isNull(s.revokedAt),
    gt(s.expiresAt, sql`now()`),
  );
@Injectable()
export class DrizzleSessionRepository implements SessionStore {
  constructor(@Inject(DATABASE) private readonly db: Database) {}
  async create(key: SessionKey, role: PublicUser['role'], expiresAt: Date) {
    await this.db.transaction(async (tx) => {
      const [account] = await tx
        .select({ id: users.id })
        .from(users)
        .where(
          and(
            eq(users.id, key.userId),
            eq(users.authorizationVersion, key.version),
            eq(users.role, role),
            eq(users.isActive, true),
          ),
        )
        .for('share');
      if (!account) throw new Error('Account changed');
      await tx.insert(s).values({ ...key, role, expiresAt });
      await tx
        .insert(securityEvents)
        .values({ event: 'session_created', userId: key.userId });
    });
  }
  async active(key: SessionKey) {
    const rows = await this.db
      .select({ id: s.id })
      .from(s)
      .innerJoin(users, eq(users.id, s.userId))
      .where(
        and(valid(key.userId), eq(s.id, key.id), eq(s.version, key.version)),
      );
    return rows.length === 1;
  }
  list(userId: string) {
    return this.db
      .select({ id: s.id, createdAt: s.createdAt, expiresAt: s.expiresAt })
      .from(s)
      .innerJoin(users, eq(users.id, s.userId))
      .where(valid(userId));
  }
  async revoke(userId: string, id?: string) {
    await this.db.transaction(async (tx) => {
      const rows = await tx
        .update(s)
        .set({ revokedAt: sql`now()` })
        .where(
          and(
            eq(s.userId, userId),
            id === undefined ? undefined : eq(s.id, id),
            isNull(s.revokedAt),
          ),
        )
        .returning({ id: s.id });
      if (rows.length)
        await tx
          .insert(securityEvents)
          .values({ event: 'session_revoked', userId });
    });
  }
}
