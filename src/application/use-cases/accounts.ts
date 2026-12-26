import { randomBytes } from 'node:crypto';
import type { Principal } from '../ports/access.port';
import type { AccountsStore, ReviewGrant } from '../ports/accounts.port';
import type { PasswordHasher } from '../ports/password-hasher.port';
import {
  IdentityDeliveryError,
  type IdentityDelivery,
} from '../ports/delivery.port';
import type { NewAccount, Target } from '../../domain/accounts';
import { proof } from './passwords';
export class ActivationRecipientDenied extends Error {}
export class ActivationDeliveryFailed extends IdentityDeliveryError {}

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
    if (this.delivery.acceptsRecipient?.(input.email) === false)
      throw new ActivationRecipientDenied();
    const invitation = proof(this.activationMinutes);
    const account = await this.store.create(
      actor,
      input,
      await this.hasher.hash(randomBytes(32).toString('base64url')),
      invitation.record,
    );
    try {
      await this.delivery.sendActivation(
        account.id,
        input.email,
        invitation.token,
        invitation.record.expiresAt,
        account.companyUserId,
      );
    } catch (error) {
      if (!(error instanceof IdentityDeliveryError)) throw error;
      await this.store.cancelPending(actor, account.id);
      throw new ActivationDeliveryFailed();
    }
    return { ...account, status: 'pending' };
  }
  transition(actor: Principal, id: string, target: Target) {
    return this.store.transition(actor, id, target);
  }
  revoke(actor: Principal, id: string) {
    return this.store.revoke(actor, id);
  }
}
