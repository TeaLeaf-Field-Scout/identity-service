import type { ReviewKey } from '../../domain/permissions';
import type { Principal } from './access.port';
import type { Proof } from './password-store.port';
import type { NewAccount, Target } from '../../domain/accounts';
export const ACCOUNTS = Symbol('ACCOUNTS');
export class Denied extends Error {}
export class Conflict extends Error {}
export type ReviewGrant = {
  estateId: string;
  divisionId: string;
  permission: ReviewKey;
  expiresAt?: string;
};
export interface AccountsStore {
  review(
    actor: Principal,
    id: string,
    update?: { version: number; grants: ReviewGrant[] },
  ): Promise<{
    version: number;
    grants: {
      estateId: string;
      divisionId: string;
      permission: string;
      expiresAt: Date | null;
    }[];
  }>;
  create(
    actor: Principal,
    account: NewAccount,
    hash: string,
    proof: Proof,
  ): Promise<{ id: string; companyUserId: string }>;
  cancelPending(actor: Principal, userId: string): Promise<void>;
  transition(actor: Principal, id: string, target: Target): Promise<void>;
  revoke(actor: Principal, id: string): Promise<void>;
}
