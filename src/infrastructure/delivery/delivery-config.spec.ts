import { randomBytes } from 'node:crypto';
import { readIdentityDeliveryConfig } from './delivery-config';

const config = (values: Record<string, string | undefined>) => ({
  get: <T = string>(key: string) => values[key] as T | undefined,
});

describe('identity delivery configuration', () => {
  it('keeps delivery disabled unless it is explicitly configured', () => {
    expect(
      readIdentityDeliveryConfig(config({ NODE_ENV: 'development' })),
    ).toBeNull();
  });

  it('requires an exact recipient allowlist for a local development sink', () => {
    const values = {
      NODE_ENV: 'development',
      IDENTITY_DELIVERY_PROVIDER: 'smtp',
      IDENTITY_SMTP_HOST: 'localhost',
      IDENTITY_SMTP_PORT: '1025',
      IDENTITY_EMAIL_FROM: 'identity@example.invalid',
      IDENTITY_DELIVERY_ALLOWED_RECIPIENTS: 'tester@example.invalid',
      WEB_APP_ORIGIN: 'http://localhost:5173',
    };
    const result = readIdentityDeliveryConfig(config(values));
    expect(result).toMatchObject({
      provider: 'smtp',
      host: 'localhost',
      port: 1025,
      allowedRecipients: new Set(['tester@example.invalid']),
    });
    expect(() =>
      readIdentityDeliveryConfig(
        config({ ...values, IDENTITY_DELIVERY_ALLOWED_RECIPIENTS: '' }),
      ),
    ).toThrow('exact recipient allowlist');
  });

  const account = {
    NODE_ENV: 'development',
    IDENTITY_DELIVERY_PROVIDER: 'smtp',
    IDENTITY_DELIVERY_RECIPIENT_MODE: 'account',
    IDENTITY_SMTP_HOST: '127.0.0.1',
    IDENTITY_SMTP_PORT: '2465',
    IDENTITY_SMTP_SECURE: 'true',
    IDENTITY_SMTP_USER: 'identity',
    IDENTITY_SMTP_PASSWORD: 'synthetic',
    IDENTITY_EMAIL_FROM: 'identity@example.invalid',
    IDENTITY_DELIVERY_RELAY_KEY: randomBytes(32).toString('base64url'),
    WEB_APP_ORIGIN: 'http://localhost:5173',
  };
  it('allows authorized transactional recipients without a list only on the private relay', () => {
    expect(
      readIdentityDeliveryConfig(config(account))?.allowedRecipients,
    ).toBeNull();
  });
  it.each([
    { IDENTITY_DELIVERY_RECIPIENT_MODE: 'anything' },
    { NODE_ENV: 'production' },
    { NODE_ENV: 'test' },
    { IDENTITY_DELIVERY_PROVIDER: 'mailpit' },
    { IDENTITY_DELIVERY_ALLOWED_RECIPIENTS: '*' },
    { IDENTITY_SMTP_HOST: 'smtp.example.invalid' },
    { IDENTITY_SMTP_SECURE: 'false' },
    { IDENTITY_SMTP_PASSWORD: '' },
    { IDENTITY_DELIVERY_RELAY_KEY: '' },
    { IDENTITY_DELIVERY_RELAY_KEY: account.IDENTITY_SMTP_PASSWORD },
  ])('rejects unsafe account delivery settings %#', (override) => {
    expect(() =>
      readIdentityDeliveryConfig(config({ ...account, ...override })),
    ).toThrow();
  });

  it('requires explicit TLS and provider approval in production', () => {
    const values = {
      NODE_ENV: 'production',
      IDENTITY_DELIVERY_PROVIDER: 'smtp',
      IDENTITY_SMTP_HOST: 'smtp.example.invalid',
      IDENTITY_SMTP_PORT: '587',
      IDENTITY_SMTP_SECURE: 'true',
      IDENTITY_EMAIL_FROM: 'identity@example.invalid',
      IDENTITY_DELIVERY_PRODUCTION_APPROVED: 'true',
      WEB_APP_ORIGIN: 'https://identity.example.invalid',
    };
    expect(readIdentityDeliveryConfig(config(values))).toMatchObject({
      provider: 'smtp',
      secure: true,
      allowedRecipients: null,
    });
    expect(() =>
      readIdentityDeliveryConfig(
        config({ ...values, IDENTITY_DELIVERY_PRODUCTION_APPROVED: 'false' }),
      ),
    ).toThrow('explicit provider approval');
    expect(() =>
      readIdentityDeliveryConfig(
        config({ ...values, IDENTITY_SMTP_SECURE: 'false' }),
      ),
    ).toThrow('must use TLS');
  });

  it('refuses SMTP in automated test mode', () => {
    expect(() =>
      readIdentityDeliveryConfig(
        config({
          NODE_ENV: 'test',
          IDENTITY_DELIVERY_PROVIDER: 'smtp',
          IDENTITY_SMTP_HOST: 'localhost',
          IDENTITY_EMAIL_FROM: 'identity@example.invalid',
          IDENTITY_DELIVERY_ALLOWED_RECIPIENTS: 'tester@example.invalid',
          WEB_APP_ORIGIN: 'http://localhost:5173',
        }),
      ),
    ).toThrow('disabled in automated tests');
  });
});
