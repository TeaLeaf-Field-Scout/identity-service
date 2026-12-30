import { EventEmitter } from 'node:events';
import { randomBytes } from 'node:crypto';
import { ConfigService } from '@nestjs/config';
import {
  ForbiddenException,
  Logger,
  ServiceUnavailableException,
  type ExecutionContext,
} from '@nestjs/common';
import { ReviewGuard } from './access.controller';

const fresh = () => randomBytes(32).toString('base64url');
function guard(key?: string, more: Record<string, string> = {}) {
  return new ReviewGuard(
    new ConfigService({
      NODE_ENV: 'development',
      REVIEW_SERVICE_KEY: key ?? '',
      ...more,
    }),
  );
}
function check(
  instance: ReviewGuard,
  key: string,
  status: number,
  remoteAddress = '127.0.0.1',
  secure = false,
  permission = 'review.queue.read_scoped',
) {
  const res = Object.assign(new EventEmitter(), { statusCode: status });
  const req = {
    res,
    secure,
    body: { permission },
    socket: { remoteAddress },
    get: (name: string) => (name === 'X-Review-Service-Key' ? key : undefined),
  };
  const context = {
    switchToHttp: () => ({ getRequest: () => req }),
  } as unknown as ExecutionContext;
  try {
    return instance.canActivate(context);
  } finally {
    res.emit('finish');
  }
}
describe('Review v1 service authentication', () => {
  beforeEach(() => {
    jest.spyOn(Logger.prototype, 'log').mockImplementation(() => undefined);
  });
  afterEach(() => {
    jest.restoreAllMocks();
  });
  it('disables the route on revocation and rejects malformed or reused key material', () => {
    expect(() => check(guard(), fresh(), 503)).toThrow(
      ServiceUnavailableException,
    );
    for (const key of ['short', 'a'.repeat(43), fresh() + '='])
      expect(() => guard(key)).toThrow('Invalid Review key');
    const key = fresh();
    for (const name of [
      'JWT_SECRET',
      'MFA_PROOF_DIGEST_KEY',
      'MFA_ENCRYPTION_KEYS',
    ])
      expect(() =>
        guard(key, {
          [name]: name === 'MFA_ENCRYPTION_KEYS' ? 'test=' + key : key,
        }),
      ).toThrow('Invalid Review key');
  });
  it('rotates on configuration reload and rejects another independent service key', () => {
    const old = fresh(),
      replacement = fresh();
    expect(check(guard(old), old, 200)).toBe(true);
    const current = guard(replacement);
    for (const invalid of [old, fresh(), ''])
      expect(() => check(current, invalid, 403)).toThrow(ForbiddenException);
    expect(check(current, replacement, 200)).toBe(true);
  });
  it('requires local transport in development and secure transport in production', () => {
    const key = fresh();
    expect(() => check(guard(key), key, 403, '192.0.2.4')).toThrow(
      ForbiddenException,
    );
    const prod = guard(key, { NODE_ENV: 'production' });
    expect(() => check(prod, key, 403)).toThrow(ForbiddenException);
    expect(check(prod, key, 200, '192.0.2.4', true)).toBe(true);
  });
  it('records only the closed outcome vocabulary and omits arbitrary input', () => {
    const key = fresh(),
      instance = guard(key);
    const audit = jest.spyOn(Logger.prototype, 'log');
    for (const [status, outcome] of [
      [200, 'allowed'],
      [400, 'invalid_request'],
      [401, 'invalid_session'],
      [403, 'denied'],
      [503, 'unavailable'],
    ] as const) {
      check(
        instance,
        key,
        status,
        '127.0.0.1',
        false,
        status === 400 ? 'untrusted-input' : 'review.details.read',
      );
      expect(audit).toHaveBeenLastCalledWith({
        event: 'review_evaluation',
        eventId: expect.any(String),
        caller: 'Review',
        status,
        outcome,
        permission: status === 400 ? undefined : 'review.details.read',
      });
    }
    expect(() => check(instance, fresh(), 403)).toThrow(ForbiddenException);
    expect(audit).toHaveBeenLastCalledWith(
      expect.objectContaining({
        caller: 'unverified',
        outcome: 'service_rejected',
        permission: undefined,
      }),
    );
    const emitted = JSON.stringify(audit.mock.calls);
    expect(emitted.includes(key) || emitted.includes('untrusted-input')).toBe(
      false,
    );
  });
});
