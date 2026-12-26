import { randomBytes } from 'node:crypto';
import { USER_ROLES } from '../../domain/entities/user.entity';
import { SmtpIdentityDelivery } from '../../infrastructure/delivery/smtp-identity-delivery';
import type { Principal } from '../ports/access.port';
import type { AccountsStore } from '../ports/accounts.port';
import type { IdentityDelivery } from '../ports/delivery.port';
import { IdentityDeliveryError } from '../ports/delivery.port';
import type { PasswordHasher } from '../ports/password-hasher.port';
import {
  Accounts,
  ActivationRecipientDenied,
  ActivationDeliveryFailed,
} from './accounts';

const actor: Principal = {
  userId: '00000000-0000-4000-8000-000000000001',
  sessionId: '00000000-0000-4000-8000-000000000002',
};

describe('account activation delivery', () => {
  it.each(USER_ROLES)(
    'uses the approved account email for %s without per-address configuration',
    async (role) => {
      const email = role.toLowerCase() + '+new@example.invalid';
      const create = jest
        .fn()
        .mockResolvedValue({ id: 'synthetic-id', companyUserId: 'USR-101' });
      const sendMail = jest
        .fn()
        .mockResolvedValue({ accepted: [email], response: '250 accepted' });
      const delivery = new SmtpIdentityDelivery(
        {
          provider: 'smtp',
          host: '127.0.0.1',
          port: 2465,
          secure: true,
          from: 'identity@example.invalid',
          webOrigin: 'http://localhost:5173',
          relayKey: randomBytes(32).toString('base64url'),
          allowedRecipients: null,
        },
        { sendMail },
      );
      const accounts = new Accounts(
        { create } as unknown as AccountsStore,
        { hash: jest.fn().mockResolvedValue('placeholder'), verify: jest.fn() },
        delivery,
        60,
      );
      const result = await accounts.create(actor, {
        role,
        email,
        fullName: 'Synthetic',
      });
      expect(result.status).toBe('pending');
      expect(create).toHaveBeenCalledTimes(1);
      expect(sendMail).toHaveBeenCalledTimes(1);
      const sent = sendMail.mock.calls[0][0] as { envelope: { to: string[] } };
      expect(sent.envelope.to).toEqual([email]);
    },
  );

  it('rejects a blocked recipient before allocating an account', async () => {
    const create = jest.fn();
    const sendActivation = jest.fn();
    const accounts = new Accounts(
      { create } as unknown as AccountsStore,
      { hash: jest.fn(), verify: jest.fn() },
      {
        acceptsRecipient: () => false,
        sendActivation,
      } as unknown as IdentityDelivery,
      60,
    );
    await expect(
      accounts.create(actor, {
        role: 'ADMINISTRATOR',
        fullName: 'Administrator',
        email: 'blocked@example.invalid',
      }),
    ).rejects.toBeInstanceOf(ActivationRecipientDenied);
    expect(create).not.toHaveBeenCalled();
    expect(sendActivation).not.toHaveBeenCalled();
  });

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
    ).rejects.toBeInstanceOf(ActivationDeliveryFailed);
    expect(cancelPending).toHaveBeenCalledWith(
      actor,
      '00000000-0000-4000-8000-000000000003',
    );
    expect(sendActivation).toHaveBeenCalledWith(
      '00000000-0000-4000-8000-000000000003',
      'supervisor@example.invalid',
      expect.stringMatching(/^[\w-]{43}$/),
      expect.any(Date),
      'USR-100',
    );
  });
});
