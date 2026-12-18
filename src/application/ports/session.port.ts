import type { PublicUser } from '../../domain/entities/user.entity';
export const SESSION_STORE = Symbol('SESSION_STORE');
export type SessionKey = { id: string; userId: string; version: number };
export interface SessionStore {
  create(
    key: SessionKey,
    role: PublicUser['role'],
    expiresAt: Date,
  ): Promise<void>;
  active(key: SessionKey): Promise<boolean>;
  list(
    userId: string,
  ): Promise<{ id: string; createdAt: Date; expiresAt: Date }[]>;
  revoke(userId: string, id?: string): Promise<void>;
}
