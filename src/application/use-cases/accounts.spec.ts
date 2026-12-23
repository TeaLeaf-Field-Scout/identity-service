import type { Principal } from '../ports/access.port';
import type { AccountsStore } from '../ports/accounts.port';
import type { IdentityDelivery } from '../ports/delivery.port';
import { IdentityDeliveryError } from '../ports/delivery.port';
import type { PasswordHasher } from '../ports/password-hasher.port';
import { Accounts } from './accounts';

const actor: Principal = {
  userId: '00000000-0000-4000-8000-000000000001',
  sessionId: '00000000-0000-4000-8000-000000000002',
};

describe('account activation delivery', () => {
  it('cancels the pending account when invitation delivery fails', async () => {
    const cancelPending = jest.fn().mockResolvedValue(undefined);
    const sendActivation = jest
      .fn()
      .mockRejectedValue(new IdentityDeliveryError());
    const store = {
      create: jest.fn().mockResolvedValue({
        id: '00000000-0000-4000-8000-000000000003',
        companyUserId: 'USR-100',
      }),
      cancelPending,
    } as unknown as AccountsStore;
    const hasher = {
      hash: jest.fn().mockResolvedValue('encoded-hash'),
      verify: jest.fn(),
    } as PasswordHasher;
    const delivery = {
      sendActivation,
    } as unknown as IdentityDelivery;
    const accounts = new Accounts(store, hasher, delivery, 60);

    await expect(
      accounts.create(actor, {
        role: 'SUPERVISOR',
        fullName: 'Synthetic Supervisor',
        email: 'supervisor@example.invalid',
      }),
    ).rejects.toBeInstanceOf(IdentityDeliveryError);
    expect(cancelPending).toHaveBeenCalledWith(
      actor,
      '00000000-0000-4000-8000-000000000003',
    );
    expect(sendActivation).toHaveBeenCalledWith(
      '00000000-0000-4000-8000-000000000003',
      'supervisor@example.invalid',
      expect.stringMatching(/^[\w-]{43}$/),
      expect.any(Date),
    );
  });
});
