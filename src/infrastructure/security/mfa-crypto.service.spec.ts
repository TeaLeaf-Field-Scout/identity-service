import { randomBytes } from 'node:crypto';
import type { ConfigService } from '@nestjs/config';
import { MfaCryptoService } from './mfa-crypto.service';

function service() {
  const settings: Record<string, string> = {
    MFA_ENCRYPTION_ACTIVE_KEY_ID: 'test',
    MFA_ENCRYPTION_KEYS: `test=${randomBytes(32).toString('base64url')}`,
    MFA_PROOF_DIGEST_KEY: randomBytes(32).toString('base64url'),
    MFA_TOTP_ISSUER: 'MFA tests',
  };
  return new MfaCryptoService({ get: (name: string) => settings[name] } as Pick<
    ConfigService,
    'get'
  >);
}

describe('MFA cryptography', () => {
  it('verifies the six-digit truncation of the RFC 6238 SHA-1 vector at epoch 59', async () => {
    const crypto = service();
    const vector = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
    await expect(
      crypto.verify(vector, '287082', new Date(59_000)),
    ).resolves.toBe(1);
    await expect(
      crypto.verify(vector, '287082', new Date(60_000)),
    ).resolves.toBe(1);
    await expect(
      crypto.verify(vector, '287082', new Date(29_000)),
    ).resolves.toBeUndefined();
    await expect(
      crypto.verify(vector, '287082', new Date(90_000)),
    ).resolves.toBeUndefined();
  });

  it('preserves leading zeros in a SHA-1 TOTP representation', async () => {
    const crypto = service();
    const vector = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
    await expect(
      crypto.verify(vector, '005924', new Date(1_234_567_890_000)),
    ).resolves.toBe(41_152_263);
  });

  it('binds encrypted secrets to their record and detects tampering', () => {
    const crypto = service();
    const secret = crypto.generateSecret();
    const sealed = crypto.encrypt(secret, 'factor:a:1');
    expect(crypto.encrypt(secret, 'factor:a:1') === sealed).toBe(false);
    expect(crypto.decrypt(sealed, 'factor:a:1') === secret).toBe(true);
    expect(() => crypto.decrypt(sealed, 'factor:b:1')).toThrow();
    const parts = sealed.split('.');
    parts[2] = Buffer.alloc(16).toString('base64url');
    expect(() => crypto.decrypt(parts.join('.'), 'factor:a:1')).toThrow();
  });
});
