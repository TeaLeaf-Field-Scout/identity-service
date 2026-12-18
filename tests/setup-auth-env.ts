import { randomBytes } from 'node:crypto';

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
