import type { PublicUser } from '../../domain/entities/user.entity';

export const MFA_STORE = Symbol('MFA_STORE');
export const MFA_CRYPTO = Symbol('MFA_CRYPTO');

export type AttemptPurpose = 'login' | 'enrollment';
export type Attempt = {
  purpose: AttemptPurpose;
  version: number;
  secret: string | null;
  failures: number;
  expiresAt: Date;
  closedAt: Date | null;
};
export type Factor = {
  version: number;
  secret: string | null;
  lastStep: number | null;
};

export interface MfaTransaction {
  user: PublicUser;
  authorizationVersion: number;
  factor(): Promise<Factor>;
  setFactor(factor: Factor): Promise<void>;
  attempt(digest: string): Promise<Attempt | undefined>;
  createAttempt(
    digest: string,
    purpose: AttemptPurpose,
    version: number,
    expiresAt: Date,
  ): Promise<void>;
  saveAttempt(
    digest: string,
    change: Partial<Pick<Attempt, 'secret' | 'failures' | 'closedAt'>>,
  ): Promise<void>;
  consumeGrant(
    digest: string,
    purpose: 'initial' | 'reset',
    now: Date,
  ): Promise<boolean>;
  consumeRecovery(digest: string, version: number, now: Date): Promise<boolean>;
  addRecoveryCodes(digests: string[], version: number): Promise<void>;
  failures(purpose: 'totp' | 'recovery', since: Date): Promise<number>;
  recordFailures(
    purpose: 'totp' | 'recovery',
    count: number,
    now: Date,
  ): Promise<void>;
  audit(
    event: 'verified' | 'enrolled' | 'locked' | 'recovery',
    sessionId?: string,
  ): Promise<void>;
}

export interface MfaStore {
  userForAttempt(digest: string): Promise<string | undefined>;
  currentVersion(userId: string): Promise<number | undefined>;
  withAdministrator<T>(
    userId: string,
    operation: (transaction: MfaTransaction) => Promise<T>,
  ): Promise<T | undefined>;
}

export interface MfaCrypto {
  reference(): string;
  digest(reference: string): string;
  recoveryDigest(code: string, userId: string): string;
  generateSecret(): string;
  encrypt(secret: string, binding: string): string;
  decrypt(secret: string, binding: string): string;
  enrollment(
    secret: string,
    companyUserId: string,
  ): Promise<{ qrCodeImage: string; setupKey: string; accountLabel: string }>;
  verify(secret: string, code: string, now: Date): Promise<number | undefined>;
}
