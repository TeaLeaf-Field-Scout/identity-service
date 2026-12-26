import { randomUUID } from 'node:crypto';
import type { AccessToken, TokenService } from '../ports/token-service.port';
import type {
  AttemptPurpose,
  MfaCrypto,
  MfaStore,
  MfaTransaction,
} from '../ports/mfa.port';
import type { PublicUser } from '../../domain/entities/user.entity';

export type MfaCode =
  | 'MFA_ENROLLMENT_AUTHORIZATION_REQUIRED'
  | 'MFA_CHALLENGE_EXPIRED'
  | 'MFA_CODE_REJECTED'
  | 'TOO_MANY_ATTEMPTS'
  | 'INVALID_CREDENTIALS';
export class MfaError extends Error {
  constructor(readonly code: MfaCode) {
    super(code);
  }
}

export type AccessSession = AccessToken & { user: PublicUser };
export type PendingMfa =
  | { status: 'mfa_required'; challenge: { challengeId: string } }
  | { status: 'mfa_enrollment_required'; enrollment: { enrollmentId: string } };

const minute = 60_000;
const budget = 10;
const budgetWindow = 15 * minute;
const attemptLimit = 5;

export class AdministratorMfa {
  constructor(
    private readonly store: MfaStore,
    private readonly crypto: MfaCrypto,
    private readonly tokens: TokenService,
    private readonly clock: () => Date = () => new Date(),
  ) {}

  private async createAttempt(
    tx: MfaTransaction,
    purpose: AttemptPurpose,
    version: number,
    now: Date,
  ): Promise<PendingMfa> {
    const reference = this.crypto.reference();
    const ttl = purpose === 'login' ? 5 : 10;
    await tx.createAttempt(
      this.crypto.digest(reference),
      purpose,
      version,
      new Date(now.getTime() + ttl * minute),
    );
    return purpose === 'login'
      ? { status: 'mfa_required', challenge: { challengeId: reference } }
      : {
          status: 'mfa_enrollment_required',
          enrollment: { enrollmentId: reference },
        };
  }

  async begin(userId: string, expectedVersion: number, authorization?: string) {
    const result = await this.store.withAdministrator(userId, async (tx) => {
      if (tx.authorizationVersion !== expectedVersion)
        return new MfaError('INVALID_CREDENTIALS');
      const now = this.clock();
      const factor = await tx.factor();
      if (factor.secret)
        return this.createAttempt(tx, 'login', factor.version, now);
      if (
        !authorization ||
        !(await tx.consumeGrant(
          this.crypto.digest(authorization),
          factor.version ? 'reset' : 'initial',
          now,
        ))
      ) {
        throw new MfaError('MFA_ENROLLMENT_AUTHORIZATION_REQUIRED');
      }
      return this.createAttempt(tx, 'enrollment', factor.version, now);
    });
    if (!result) throw new MfaError('INVALID_CREDENTIALS');
    return result;
  }

  async recover(userId: string, expectedVersion: number, code: string) {
    const result = await this.store.withAdministrator(userId, async (tx) => {
      if (tx.authorizationVersion !== expectedVersion)
        return new MfaError('INVALID_CREDENTIALS');
      const now = this.clock();
      const factor = await tx.factor();
      const failures = await tx.failures(
        'recovery',
        new Date(now.getTime() - budgetWindow),
      );
      if (failures >= budget) return new MfaError('TOO_MANY_ATTEMPTS');
      if (
        !factor.secret ||
        !(await tx.consumeRecovery(
          this.crypto.recoveryDigest(code, userId),
          factor.version,
          now,
        ))
      ) {
        await tx.recordFailures('recovery', failures + 1, now);
        if (failures + 1 === budget) await tx.audit('locked');
        return new MfaError(
          failures + 1 === budget ? 'TOO_MANY_ATTEMPTS' : 'INVALID_CREDENTIALS',
        );
      }
      const version = factor.version + 1;
      await tx.setFactor({ version, secret: null, lastStep: null });
      await tx.audit('recovery');
      return this.createAttempt(tx, 'enrollment', version, now);
    });
    if (result instanceof MfaError) throw result;
    if (!result) throw new MfaError('INVALID_CREDENTIALS');
    return result;
  }

  private async useAttempt<T>(
    reference: string,
    purpose: AttemptPurpose,
    operation: (
      tx: MfaTransaction,
      digest: string,
      attempt: NonNullable<Awaited<ReturnType<MfaTransaction['attempt']>>>,
      factor: Awaited<ReturnType<MfaTransaction['factor']>>,
      now: Date,
    ) => Promise<T>,
  ): Promise<T> {
    const digest = this.crypto.digest(reference);
    const userId = await this.store.userForAttempt(digest);
    if (!userId) throw new MfaError('MFA_CHALLENGE_EXPIRED');
    const result = await this.store.withAdministrator(userId, async (tx) => {
      const attempt = await tx.attempt(digest);
      const factor = await tx.factor();
      const now = this.clock();
      if (
        !attempt ||
        attempt.purpose !== purpose ||
        attempt.version !== factor.version ||
        attempt.expiresAt <= now
      )
        throw new MfaError('MFA_CHALLENGE_EXPIRED');
      if (attempt.failures >= attemptLimit)
        throw new MfaError('TOO_MANY_ATTEMPTS');
      if (
        attempt.closedAt ||
        (purpose === 'login' ? !factor.secret : !!factor.secret)
      ) {
        throw new MfaError('MFA_CHALLENGE_EXPIRED');
      }
      return { value: await operation(tx, digest, attempt, factor, now) };
    });
    if (!result) throw new MfaError('MFA_CHALLENGE_EXPIRED');
    return result.value;
  }

  async startEnrollment(reference: string) {
    const pending = await this.useAttempt(
      reference,
      'enrollment',
      async (tx, digest, attempt) => {
        const binding = `pending:${tx.user.id}:${digest}`;
        if (attempt.secret)
          return {
            secret: this.crypto.decrypt(attempt.secret, binding),
            label: tx.user.companyUserId,
          };
        const secret = this.crypto.generateSecret();
        await tx.saveAttempt(digest, {
          secret: this.crypto.encrypt(secret, binding),
        });
        return { secret, label: tx.user.companyUserId };
      },
    );
    return this.crypto.enrollment(pending.secret, pending.label);
  }

  private async complete(
    reference: string,
    code: string,
    purpose: AttemptPurpose,
  ) {
    const result = await this.useAttempt(
      reference,
      purpose,
      async (tx, digest, attempt, factor, now) => {
        const failures = await tx.failures(
          'totp',
          new Date(now.getTime() - budgetWindow),
        );
        if (failures >= budget) return new MfaError('TOO_MANY_ATTEMPTS');
        const encrypted = purpose === 'login' ? factor.secret : attempt.secret;
        if (!encrypted) throw new MfaError('MFA_CHALLENGE_EXPIRED');
        const binding =
          purpose === 'login'
            ? `factor:${tx.user.id}:${factor.version}`
            : `pending:${tx.user.id}:${digest}`;
        const secret = this.crypto.decrypt(encrypted, binding);
        const step = await this.crypto.verify(secret, code, now);
        if (
          step === undefined ||
          (factor.lastStep !== null && step <= factor.lastStep)
        ) {
          await tx.saveAttempt(digest, { failures: attempt.failures + 1 });
          await tx.recordFailures('totp', failures + 1, now);
          const locked =
            attempt.failures + 1 === attemptLimit || failures + 1 === budget;
          if (locked) await tx.audit('locked');
          return new MfaError(
            locked ? 'TOO_MANY_ATTEMPTS' : 'MFA_CODE_REJECTED',
          );
        }
        const enrolling = purpose === 'enrollment';
        const version = enrolling ? factor.version + 1 : factor.version;
        const recoveryCodes = enrolling
          ? Array.from({ length: 10 }, () => this.crypto.reference())
          : [];
        await tx.setFactor({
          version,
          lastStep: step,
          secret: enrolling
            ? this.crypto.encrypt(secret, `factor:${tx.user.id}:${version}`)
            : encrypted,
        });
        if (enrolling)
          await tx.addRecoveryCodes(
            recoveryCodes.map((item) =>
              this.crypto.recoveryDigest(item, tx.user.id),
            ),
            version,
          );
        await tx.saveAttempt(digest, { closedAt: now, secret: null });
        // Bind the successful MFA audit row to precisely the session it authorizes.
        const sessionId = randomUUID();
        await tx.audit(enrolling ? 'enrolled' : 'verified', sessionId);
        return {
          sessionId,
          user: tx.user,
          authorizationVersion: tx.authorizationVersion,
          version,
          recoveryCodes,
        };
      },
    );
    if (result instanceof MfaError) throw result;
    const token = await this.tokens.issue(
      result.user.id,
      result.user.role,
      result.authorizationVersion,
      result.version,
      result.sessionId,
    );
    return {
      session: { ...token, user: result.user },
      recoveryCodes: result.recoveryCodes,
    };
  }

  async verify(reference: string, code: string) {
    return (await this.complete(reference, code, 'login')).session;
  }

  confirmEnrollment(reference: string, code: string) {
    return this.complete(reference, code, 'enrollment');
  }
}
