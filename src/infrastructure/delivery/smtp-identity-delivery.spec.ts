import { IdentityDeliveryError } from '../../application/ports/delivery.port';
import type { SmtpDeliveryConfig } from './delivery-config';
import { SmtpIdentityDelivery } from './smtp-identity-delivery';

const configuration: SmtpDeliveryConfig = {
  provider: 'smtp',
  host: 'localhost',
  port: 1025,
  secure: false,
  from: 'identity@example.invalid',
  webOrigin: 'http://localhost:5173',
  allowedRecipients: new Set(['tester@example.invalid']),
};

describe('SMTP identity delivery', () => {
  it('sends an activation invitation to an allowlisted address', async () => {
    const sendMail = jest
      .fn()
      .mockResolvedValue({
        accepted: ['tester@example.invalid'],
        response: '250 Accepted',
      });
    const delivery = new SmtpIdentityDelivery(configuration, { sendMail });
    const expiresAt = new Date('2030-01-01T00:00:00.000Z');

    await delivery.sendActivation(
      'synthetic-user',
      'Tester@Example.Invalid',
      'synthetic-activation-proof',
      expiresAt,
    );

    expect(sendMail).toHaveBeenCalledWith(
      expect.objectContaining({
        to: 'tester@example.invalid',
        text: expect.stringContaining(
          'http://localhost:5173/activate?token=synthetic-activation-proof',
        ),
      }),
    );
  });

  it('does not send an enrollment grant to an address outside the allowlist', async () => {
    const sendMail = jest.fn();
    const delivery = new SmtpIdentityDelivery(configuration, { sendMail });

    await expect(
      delivery.sendMfaEnrollmentGrant(
        'synthetic-user',
        'other@example.invalid',
        'synthetic-mfa-grant',
        new Date('2030-01-01T00:00:00.000Z'),
      ),
    ).rejects.toBeInstanceOf(IdentityDeliveryError);
    expect(sendMail).not.toHaveBeenCalled();
  });

  it('sanitizes transport errors and does not propagate provider details', async () => {
    const sendMail = jest
      .fn()
      .mockRejectedValue(new Error('private smtp diagnostic'));
    const delivery = new SmtpIdentityDelivery(configuration, { sendMail });

    await expect(
      delivery.sendRecoveryCode(
        'synthetic-user',
        'tester@example.invalid',
        '123456',
        new Date('2030-01-01T00:00:00.000Z'),
      ),
    ).rejects.toMatchObject({
      name: 'IdentityDeliveryError',
      message: 'Identity email delivery failed',
    });
  });
});
