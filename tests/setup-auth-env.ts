import { randomBytes } from 'node:crypto';

// Do not inherit a developer's database, email provider or operator secrets.
process.env.NODE_ENV = 'test';
for (const key of Object.keys(process.env)) {
  if (
    /^(IDENTITY_SMTP_|IDENTITY_DELIVERY_|IDENTITY_EMAIL_|IDENTITY_OPERATOR_|DATABASE_URL$|REVIEW_SERVICE_KEY$|EXPORT_IDENTITY_SPEC$)/.test(
      key,
    )
  )
    delete process.env[key];
}
process.env.MFA_ENCRYPTION_ACTIVE_KEY_ID = 'test';
process.env.MFA_ENCRYPTION_KEYS =
  'test=' + randomBytes(32).toString('base64url');
process.env.MFA_PROOF_DIGEST_KEY = randomBytes(32).toString('base64url');
process.env.MFA_TOTP_ISSUER = 'Isolated Identity';
process.env.JWT_SECRET = randomBytes(32).toString('base64url');
process.env.JWT_ISSUER = 'identity-test';
process.env.JWT_AUDIENCE = 'identity-test-client';
process.env.JWT_ACCESS_TOKEN_TTL = '60';
process.env.LOGIN_RATE_LIMIT = '2';
process.env.LOGIN_RATE_WINDOW_SECONDS = '60';

if (process.env.TEST_BASELINE_ONLY !== 'yes') {
  delete process.env.MFA_INTEGRATION_RUNTIME_URL;
  delete process.env.MFA_INTEGRATION_OPERATOR_URL;
}
