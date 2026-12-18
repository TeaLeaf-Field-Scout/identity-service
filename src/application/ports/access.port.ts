import type { Grant } from '../../domain/scoped-access';
import type { PublicUser } from '../../domain/entities/user.entity';
export const ACCESS = Symbol('ACCESS');
export type Principal = { userId: string; sessionId: string };
export type Context = Principal & {
  role: PublicUser['role'];
  authorizationVersion: number;
  expiresAt: Date;
  grants: Grant[];
  permissions: string[];
};
export interface AccessStore {
  context(principal: Principal): Promise<Context | undefined>;
}
