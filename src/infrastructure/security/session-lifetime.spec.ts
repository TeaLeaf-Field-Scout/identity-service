import { randomBytes, randomUUID } from 'node:crypto';
import { ConfigService } from '@nestjs/config';
import { JwtService } from '@nestjs/jwt';
import { readAuthConfig } from './auth-config';
import { JwtTokenService } from './jwt-token.service';

const secret = randomBytes(32).toString('base64url');
function config(ttl: string) {
  return readAuthConfig(
    new ConfigService({
      JWT_SECRET: secret,
      JWT_ISSUER: 'test',
      JWT_AUDIENCE: 'test',
      JWT_ACCESS_TOKEN_TTL: ttl,
    }),
  );
}

describe('authenticated session lifetime', () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

  it.each(['', '0', '-1', '1.5', '1h', '3601', 'Infinity'])(
    'rejects invalid seconds %s',
    (ttl) => {
      expect(() => config(ttl)).toThrow('JWT_ACCESS_TOKEN_TTL');
    },
  );

  it.each(['ADMINISTRATOR', 'SUPERVISOR'] as const)(
    'aligns JWT and session expiry for %s',
    async (role) => {
      const start = 1800000000000;
      const clock = jest.spyOn(Date, 'now').mockReturnValue(start);
      const jwt = new JwtService();
      const store = {
        create: jest.fn(),
        active: jest.fn().mockResolvedValue(true),
        list: jest.fn(),
        revoke: jest.fn(),
      };
      const service = new JwtTokenService(jwt, config('3600'), store);
      const { accessToken, expiresIn } = await service.issue(
        randomUUID(),
        role,
        1,
        role === 'ADMINISTRATOR' ? 1 : undefined,
      );
      expect(expiresIn).toBe(3600);
      const claims = jwt.decode<{ exp: number; iat: number }>(accessToken);
      expect(claims.exp - claims.iat).toBe(3600);
      expect(store.create).toHaveBeenCalledWith(
        expect.anything(),
        role,
        new Date(claims.exp * 1000),
      );
      const shorter = new JwtTokenService(jwt, config('900'), store);
      expect(await shorter.verify(accessToken)).toBeUndefined();
      clock.mockReturnValue(start + 3599000);
      expect(await service.verify(accessToken)).toBeDefined();
      store.active.mockResolvedValueOnce(false);
      expect(await service.verify(accessToken)).toBeUndefined();
      clock.mockReturnValue(start + 3600000);
      expect(await service.verify(accessToken)).toBeUndefined();
    },
  );
});
