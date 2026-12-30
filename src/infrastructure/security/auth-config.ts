import type { ConfigService } from '@nestjs/config';

export function readAuthConfig(config: ConfigService) {
  const encoded = config.get<string>('JWT_SECRET') ?? '';
  const secret = Buffer.from(encoded, 'base64url');
  if (
    secret.length < 32 ||
    secret.toString('base64url') !== encoded ||
    new Set(secret).size < 16
  ) {
    throw new Error(
      'JWT_SECRET must be a base64url-encoded random secret of at least 32 bytes',
    );
  }

  function required(key: string) {
    const value = config.get<string>(key)?.trim();
    if (!value) throw new Error(`${key} is required`);
    return value;
  }

  function integer(key: string, fallback: number, min: number, max: number) {
    const value = config.get<string>(key) ?? String(fallback);
    const parsed = Number(value);
    if (!/^\d+$/.test(value) || parsed < min || parsed > max) {
      throw new Error(`${key} must be an integer from ${min} to ${max}`);
    }
    return parsed;
  }

  return {
    secret,
    issuer: required('JWT_ISSUER'),
    audience: required('JWT_AUDIENCE'),
    activationMinutes: integer('ACTIVATION_TTL_MINUTES', 1440, 1, 1440),
    expiresIn: integer('JWT_ACCESS_TOKEN_TTL', 900, 1, 3600),
    limit: integer('LOGIN_RATE_LIMIT', 5, 1, 100),
    windowMs: integer('LOGIN_RATE_WINDOW_SECONDS', 60, 1, 3600) * 1000,
  };
}
