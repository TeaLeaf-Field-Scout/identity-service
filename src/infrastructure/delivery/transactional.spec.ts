import { Logger } from '@nestjs/common';
import { readIdentityDeliveryConfig } from './delivery-config';
import { SmtpIdentityDelivery } from './smtp-identity-delivery';
import { renderIdentityEmail } from './identity-email';

const recipient = 'approved@example.invalid';
const local = {
  NODE_ENV: 'development',
  IDENTITY_DELIVERY_PROVIDER: 'mailpit',
  IDENTITY_SMTP_HOST: '127.0.0.1',
  IDENTITY_SMTP_PORT: '1025',
  IDENTITY_EMAIL_FROM: 'system@example.invalid',
  WEB_APP_ORIGIN: 'http://localhost:5173',
  IDENTITY_DELIVERY_ALLOWED_RECIPIENTS: recipient,
};
function configure(overrides: Record<string, string | undefined> = {}) {
  const values: Record<string, string | undefined> = { ...local, ...overrides };
  const config = readIdentityDeliveryConfig({
    get: <T = string>(key: string) => values[key] as T | undefined,
  });
  if (!config) throw new Error('Expected synthetic profile');
  return config;
}
const expiresAt = new Date('2030-01-02T15:04:00Z');
describe('isolated identity delivery', () => {
  afterEach(() => jest.restoreAllMocks());
  it.each([
    { NODE_ENV: 'production' },
    { NODE_ENV: 'test' },
    { WEB_APP_ORIGIN: 'https://app.example.com' },
    { IDENTITY_SMTP_HOST: 'smtp.example.invalid' },
    { IDENTITY_SMTP_PORT: '2465' },
    { IDENTITY_DELIVERY_ALLOWED_RECIPIENTS: 'employee@example.com' },
    { IDENTITY_SMTP_USER: 'synthetic', IDENTITY_SMTP_PASSWORD: 'synthetic' },
  ])('rejects unsafe Mailpit configuration %#', (overrides) => {
    expect(() => configure(overrides)).toThrow();
  });
  it.each([
    'https://localhost',
    'https://127.0.0.1',
    'https://[::1]',
    'https://a.localhost.',
    'http://example.com',
  ])('rejects a local or insecure production origin %#', (origin) => {
    expect(() =>
      configure({
        NODE_ENV: 'production',
        IDENTITY_DELIVERY_PROVIDER: 'smtp',
        IDENTITY_SMTP_SECURE: 'true',
        IDENTITY_DELIVERY_PRODUCTION_APPROVED: 'true',
        WEB_APP_ORIGIN: origin,
      }),
    ).toThrow();
  });
  it('holds a synthetic delivery until acknowledgement and records only safe fields', async () => {
    const log = jest
      .spyOn(Logger.prototype, 'log')
      .mockImplementation(() => undefined);
    let accept!: () => void;
    const wait = new Promise<void>((resolve) => {
      accept = resolve;
    });
    const sendMail = jest.fn(async () => {
      await wait;
      return { accepted: [recipient], response: '250 private-diagnostic' };
    });
    const adapter = new SmtpIdentityDelivery(configure(), { sendMail });
    const pending = adapter.sendActivation(
      'fixture',
      recipient,
      'fixture-value',
      expiresAt,
      'USR-101',
    );
    expect(log).not.toHaveBeenCalled();
    accept();
    const receipt = await pending;
    expect(receipt.status).toBe('relay_accepted');
    expect(log).toHaveBeenCalledWith({
      kind: 'activation',
      transport: 'smtp',
      attemptId: receipt.attemptId,
      status: 'relay_accepted',
      responseCode: 250,
    });
    expect(sendMail).toHaveBeenCalledTimes(1);
  });
  it.each([
    [451, 'RCPT TO', 'temporary'],
    [550, 'RCPT TO', 'permanent'],
    [450, 'DATA', 'uncertain'],
    [undefined, 'CONN', 'uncertain'],
  ] as const)(
    'classifies rejection without leaking diagnostics %#',
    async (responseCode, command, reason) => {
      const log = jest
        .spyOn(Logger.prototype, 'error')
        .mockImplementation(() => undefined);
      const sendMail = jest.fn().mockRejectedValue({
        command,
        responseCode,
        response: 'sensitive-diagnostic',
      });
      const adapter = new SmtpIdentityDelivery(configure(), { sendMail });
      await expect(
        adapter.sendRecoveryCode(
          'fixture',
          recipient,
          'fixture-value',
          expiresAt,
        ),
      ).rejects.toMatchObject({ reason });
      expect(sendMail).toHaveBeenCalledTimes(1);
      expect(log).toHaveBeenCalledWith({
        attemptId: expect.any(String),
        kind: 'recovery',
        status: reason,
        transport: 'smtp',
        responseCode,
      });
    },
  );
  it('does not report success for the wrong recipient', async () => {
    jest.spyOn(Logger.prototype, 'error').mockImplementation(() => undefined);
    const adapter = new SmtpIdentityDelivery(configure(), {
      sendMail: async () => ({
        accepted: ['other@example.invalid'],
        response: '250 OK',
      }),
    });
    await expect(
      adapter.sendSecurityNotice('fixture', recipient, 'password_changed'),
    ).rejects.toMatchObject({ reason: 'uncertain' });
  });
  it('renders independent contact notices without exposing a proof in the subject', () => {
    const kinds = ['current', 'proposed', 'reminder'] as const;
    const subjects = new Set<string>();
    for (const kind of kinds) {
      const message = renderIdentityEmail(
        { kind, value: '<fixture>' },
        local.WEB_APP_ORIGIN,
      );
      expect(message.subject).not.toContain('fixture');
      expect(message.text).toContain('<fixture>');
      expect(message.html).toContain('&lt;fixture&gt;');
      expect(message.html).not.toContain('<fixture>');
      subjects.add(message.subject);
    }
    expect(subjects.size).toBe(3);
    expect(
      renderIdentityEmail(
        { kind: 'security', notice: 'account_activated' },
        local.WEB_APP_ORIGIN,
      ).text,
    ).toContain('activated');
  });
  it('renders multipart activation, recovery, enrollment and security content with safe markup', () => {
    const a = renderIdentityEmail(
      {
        kind: 'activation',
        invitation: 'fixture',
        expiresAt,
        companyUserId: 'USR-101',
      },
      local.WEB_APP_ORIGIN,
    );
    for (const part of [a.text, a.html]) {
      expect(
        part.includes('USR-101') &&
          part.includes('2030') &&
          part.includes('UTC') &&
          part.includes('IT support'),
      ).toBe(true);
    }
    expect(a.html.includes('<a href=')).toBe(true);
    for (const kind of ['recovery', 'enrollment'] as const) {
      const m = renderIdentityEmail(
        { kind, code: '<fixture>', expiresAt },
        local.WEB_APP_ORIGIN,
      );
      expect(
        m.html.includes('&lt;fixture&gt;') && m.text.includes('<fixture>'),
      ).toBe(true);
    }
    const security = renderIdentityEmail(
      { kind: 'security', notice: 'mfa_enrolled' },
      local.WEB_APP_ORIGIN,
    );
    expect(
      security.html.includes('authenticator') &&
        !security.html.includes('href='),
    ).toBe(true);
  });
});
