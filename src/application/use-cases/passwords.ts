import type { LoginProtection } from '../ports/login-protection.port';
import { MfaError } from './administrator-mfa.use-case';
import { randomBytes, randomInt, createHash, createHmac } from 'node:crypto';
import type { PasswordStore } from '../ports/password-store.port';
import {
  IdentityDeliveryError,
  type IdentityDelivery,
} from '../ports/delivery.port';
import type { PasswordHasher } from '../ports/password-hasher.port';
import { LoginUseCase, InvalidCredentialsError } from './login.use-case';
export const digest = (token: string) =>
  createHash('sha256').update(token).digest('hex');
export function proof(minutes: number) {
  const token = randomBytes(32).toString('base64url');
  return {
    token,
    record: {
      digest: digest(token),
      expiresAt: new Date(Date.now() + minutes * 60000),
    },
  };
}
export class Passwords {
  constructor(
    private readonly store: PasswordStore,
    private readonly delivery: IdentityDelivery | null,
    private readonly hasher: PasswordHasher,
    private readonly login: LoginUseCase,
    private readonly key: Buffer,
    private readonly protection: LoginProtection,
  ) {}
  private code(id: string, code: string) {
    return createHmac('sha256', this.key)
      .update('recovery:' + id + ':' + code)
      .digest('hex');
  }
  async forgot(companyUserId: string) {
    if (!this.delivery) throw new Error('Delivery disabled');
    if (!(await this.protection.reserve(companyUserId, 'forgot')))
      throw new MfaError('TOO_MANY_ATTEMPTS');
    const { token, record } = proof(10);
    const code = randomInt(1000000).toString().padStart(6, '0');
    const recipient = await this.store.request(
      companyUserId,
      record,
      this.code(token, code),
    );
    if (recipient) {
      try {
        await this.delivery.sendRecoveryCode(
          recipient.userId,
          recipient.email,
          code,
          record.expiresAt,
        );
      } catch (error) {
        if (!(error instanceof IdentityDeliveryError)) throw error;
      }
    }
    return {
      recoveryId: token,
      codeExpiresAt: record.expiresAt,
      resendAvailableAt: null,
    };
  }
  async verify(id: string, code: string) {
    const reset = proof(5);
    if (
      !(await this.store.exchange(
        digest(id),
        this.code(id, code),
        reset.record,
      ))
    )
      throw new InvalidCredentialsError();
    return { resetToken: reset.token, expiresAt: reset.record.expiresAt };
  }
  async inspect(token: string) {
    const result = await this.store.inspect(digest(token));
    if (!result) throw new InvalidCredentialsError();
    return result;
  }
  async finish(
    purpose: 'activation' | 'reset',
    token: string,
    password: string,
  ) {
    if (
      !(await this.store.replace(await this.hasher.hash(password), {
        purpose,
        digest: digest(token),
      }))
    )
      throw new InvalidCredentialsError();
    if (purpose === 'activation') return { status: 'activated' };
  }
  async change(
    company: string,
    userId: string,
    sessionId: string,
    current: string,
    password: string,
  ) {
    const user = await this.login.authenticate(company, current);
    if (
      user.id !== userId ||
      !(await this.store.replace(await this.hasher.hash(password), {
        purpose: 'change',
        userId,
        sessionId,
        version: user.authorizationVersion,
      }))
    )
      throw new InvalidCredentialsError();
  }
}
