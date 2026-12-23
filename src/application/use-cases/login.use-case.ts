import type { LoginProtection } from '../ports/login-protection.port';
import { toPublicUser } from '../../domain/entities/user.entity';
import type { UserRepository } from '../../domain/repositories/user.repository';
import {
  MalformedPasswordHashError,
  type PasswordHasher,
} from '../ports/password-hasher.port';
import type { TokenService } from '../ports/token-service.port';
import { type AdministratorMfa, MfaError } from './administrator-mfa.use-case';

export class InvalidCredentialsError extends Error {}

export const COMPANY_USER_ID_MAX_LENGTH = 64;
export const PASSWORD_MAX_LENGTH = 256;

export class LoginUseCase {
  constructor(
    private readonly users: UserRepository,
    private readonly passwords: PasswordHasher,
    private readonly tokens: TokenService,
    private readonly dummyHash: string,
    private readonly mfa?: Pick<AdministratorMfa, 'begin' | 'recover'>,
    private readonly protection?: LoginProtection,
  ) {}

  async authenticate(companyUserId: string, password: string) {
    if (
      !/\S/u.test(companyUserId) ||
      companyUserId.includes('\0') ||
      Array.from(companyUserId).length > COMPANY_USER_ID_MAX_LENGTH ||
      !password ||
      Array.from(password).length > PASSWORD_MAX_LENGTH
    ) {
      throw new InvalidCredentialsError();
    }

    if (this.protection && !(await this.protection.reserve(companyUserId)))
      throw new MfaError('TOO_MANY_ATTEMPTS');
    const user = await this.users.findByCompanyUserId(companyUserId);
    let matches: boolean;
    try {
      matches = await this.passwords.verify(
        user?.passwordHash ?? this.dummyHash,
        password,
      );
    } catch (error) {
      if (!(error instanceof MalformedPasswordHashError)) throw error;
      await this.passwords.verify(this.dummyHash, password);
      await this.protection?.record(false);
      throw new InvalidCredentialsError();
    }

    await this.protection?.record(!!user?.isActive && matches, user?.id);
    if (!user?.isActive || !matches) throw new InvalidCredentialsError();

    return user;
  }

  async execute(
    companyUserId: string,
    password: string,
    authorization?: string,
    application: 'web' | 'mobile' = 'web',
  ) {
    const user = await this.authenticate(companyUserId, password);
    if ((user.role === 'FIELD_WORKER') !== (application === 'mobile'))
      throw new InvalidCredentialsError();
    if (user.role === 'ADMINISTRATOR') {
      if (!this.mfa)
        throw new MfaError('MFA_ENROLLMENT_AUTHORIZATION_REQUIRED');
      return this.mfa.begin(user.id, user.authorizationVersion, authorization);
    }
    return {
      ...(await this.tokens.issue(
        user.id,
        user.role,
        user.authorizationVersion,
      )),
      user: toPublicUser(user),
    };
  }

  async recover(companyUserId: string, password: string, recoveryCode: string) {
    const user = await this.authenticate(companyUserId, password);
    if (user.role !== 'ADMINISTRATOR' || !this.mfa)
      throw new InvalidCredentialsError();
    return this.mfa.recover(user.id, user.authorizationVersion, recoveryCode);
  }
}
