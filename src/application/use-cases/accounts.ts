import { randomBytes } from 'node:crypto';
import type { Principal } from '../ports/access.port';
import type { AccountsStore, ReviewGrant } from '../ports/accounts.port';
import type { PasswordHasher } from '../ports/password-hasher.port';
import type { IdentityDelivery } from '../ports/delivery.port';
import type { NewAccount, Target } from '../../domain/accounts';
import { proof } from './passwords';
export class Accounts {
  constructor(
    private readonly store: AccountsStore,
    private readonly hasher: PasswordHasher,
    private readonly delivery: IdentityDelivery | null,
    private readonly activationMinutes: number,
  ) {}
  review(
    actor: Principal,
    id: string,
    update?: { version: number; grants: ReviewGrant[] },
  ) {
    return this.store.review(actor, id, update);
  }
  async create(actor: Principal, input: NewAccount) {
    if (!this.delivery) throw new Error('Delivery disabled');
    const invitation = proof(this.activationMinutes);
    const account = await this.store.create(
      actor,
      input,
      await this.hasher.hash(randomBytes(32).toString('base64url')),
      invitation.record,
    );
    await this.delivery.sendActivation(
      account.id,
      invitation.token,
      invitation.record.expiresAt,
    );
    return { ...account, status: 'pending' };
  }
  transition(actor: Principal, id: string, target: Target) {
    return this.store.transition(actor, id, target);
  }
  revoke(actor: Principal, id: string) {
    return this.store.revoke(actor, id);
  }
}
