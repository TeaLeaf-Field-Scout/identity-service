import { SecurityNotices } from './infrastructure/delivery/security-notices';
import { ContactController } from './presentation/controllers/contact.controller';
import { AdministrationController } from './presentation/controllers/administration.controller';
import {
  PersonalController,
  WorkspaceOperations,
} from './presentation/controllers/workspace.controller';
import { DirectoryController } from './presentation/controllers/directory.controller';
import {
  AccountsController,
  ManagementGuard,
} from './presentation/controllers/accounts.controller';
import { Accounts } from './application/use-cases/accounts';
import {
  ACCOUNTS,
  type AccountsStore,
} from './application/ports/accounts.port';
import { DrizzleAccountsRepository } from './infrastructure/repositories/drizzle-accounts.repository';
import {
  AccessController,
  ReviewGuard,
} from './presentation/controllers/access.controller';
import { Authorization } from './application/use-cases/authorization';
import { ACCESS, type AccessStore } from './application/ports/access.port';
import { DrizzleAccessRepository } from './infrastructure/repositories/drizzle-access.repository';
import { PasswordController } from './presentation/controllers/password.controller';
import { Passwords } from './application/use-cases/passwords';
import {
  PASSWORD_STORE,
  DELIVERY,
  type PasswordStore,
} from './application/ports/password-store.port';
import type { IdentityDelivery } from './application/ports/delivery.port';
import { DrizzlePasswordRepository } from './infrastructure/repositories/drizzle-password.repository';
import { readIdentityDeliveryConfig } from './infrastructure/delivery/delivery-config';
import { SmtpIdentityDelivery } from './infrastructure/delivery/smtp-identity-delivery';
import {
  LOGIN_PROTECTION,
  type LoginProtection,
} from './application/ports/login-protection.port';
import { DrizzleLoginProtection } from './infrastructure/repositories/drizzle-login-protection';
import { SessionController } from './presentation/controllers/session.controller';
import {
  SESSION_STORE,
  type SessionStore,
} from './application/ports/session.port';
import { DrizzleSessionRepository } from './infrastructure/repositories/drizzle-session.repository';
import { randomBytes } from 'node:crypto';
import {
  BadRequestException,
  type MiddlewareConsumer,
  Module,
  type NestModule,
  ValidationPipe,
} from '@nestjs/common';
import type { NextFunction, Request, Response } from 'express';
import { ConfigModule, ConfigService } from '@nestjs/config';
import { APP_PIPE } from '@nestjs/core';
import { JwtModule, JwtService } from '@nestjs/jwt';
import { ThrottlerModule } from '@nestjs/throttler';
import {
  PASSWORD_HASHER,
  type PasswordHasher,
} from './application/ports/password-hasher.port';
import {
  TOKEN_SERVICE,
  type TokenService,
} from './application/ports/token-service.port';
import { GetCurrentUserUseCase } from './application/use-cases/get-current-user.use-case';
import { LoginUseCase } from './application/use-cases/login.use-case';
import {
  USER_REPOSITORY,
  type UserRepository,
} from './domain/repositories/user.repository';
import { DatabaseModule } from './infrastructure/database/database.module';
import { DrizzleUserRepository } from './infrastructure/repositories/drizzle-user.repository';
import { Argon2PasswordService } from './infrastructure/security/argon2-password.service';
import { readAuthConfig } from './infrastructure/security/auth-config';
import { JwtTokenService } from './infrastructure/security/jwt-token.service';
import { AuthController } from './presentation/controllers/auth.controller';
import { JwtAuthGuard } from './presentation/guards/jwt-auth.guard';
import {
  MFA_CRYPTO,
  MFA_STORE,
  type MfaCrypto,
  type MfaStore,
} from './application/ports/mfa.port';
import { AdministratorMfa } from './application/use-cases/administrator-mfa.use-case';
import { DrizzleMfaRepository } from './infrastructure/repositories/drizzle-mfa.repository';
import { MfaCryptoService } from './infrastructure/security/mfa-crypto.service';
import { MfaController } from './presentation/controllers/mfa.controller';

@Module({
  imports: [
    DatabaseModule,
    JwtModule.register({}),
    ThrottlerModule.forRootAsync({
      imports: [ConfigModule],
      inject: [ConfigService],
      useFactory: (config: ConfigService) => {
        const { limit, windowMs } = readAuthConfig(config);
        return [{ limit, ttl: windowMs }];
      },
    }),
  ],
  controllers: [
    AuthController,
    MfaController,
    SessionController,
    PasswordController,
    AccessController,
    AdministrationController,
    PersonalController,
    ContactController,
    DirectoryController,
    AccountsController,
  ],
  providers: [
    WorkspaceOperations,
    SecurityNotices,
    ManagementGuard,
    { provide: ACCOUNTS, useClass: DrizzleAccountsRepository },
    {
      provide: Accounts,
      inject: [ACCOUNTS, PASSWORD_HASHER, DELIVERY, ConfigService],
      useFactory: (
        store: AccountsStore,
        hasher: PasswordHasher,
        delivery: IdentityDelivery | null,
        config: ConfigService,
      ) =>
        new Accounts(
          store,
          hasher,
          delivery,
          readAuthConfig(config).activationMinutes,
        ),
    },
    ReviewGuard,
    { provide: ACCESS, useClass: DrizzleAccessRepository },
    {
      provide: Authorization,
      inject: [ACCESS],
      useFactory: (access: AccessStore) => new Authorization(access),
    },
    {
      provide: DELIVERY,
      inject: [ConfigService],
      useFactory: (config: ConfigService): IdentityDelivery | null => {
        const delivery = readIdentityDeliveryConfig(config);
        return delivery ? new SmtpIdentityDelivery(delivery) : null;
      },
    },
    { provide: PASSWORD_STORE, useClass: DrizzlePasswordRepository },
    {
      provide: Passwords,
      inject: [
        PASSWORD_STORE,
        DELIVERY,
        PASSWORD_HASHER,
        LoginUseCase,
        ConfigService,
        LOGIN_PROTECTION,
      ],
      useFactory: (
        store: PasswordStore,
        delivery: IdentityDelivery | null,
        hasher: PasswordHasher,
        login: LoginUseCase,
        config: ConfigService,
        protection: LoginProtection,
      ) =>
        new Passwords(
          store,
          delivery,
          hasher,
          login,
          readAuthConfig(config).secret,
          protection,
        ),
    },
    { provide: LOGIN_PROTECTION, useClass: DrizzleLoginProtection },
    { provide: SESSION_STORE, useClass: DrizzleSessionRepository },
    { provide: USER_REPOSITORY, useClass: DrizzleUserRepository },
    { provide: PASSWORD_HASHER, useClass: Argon2PasswordService },
    { provide: MFA_STORE, useClass: DrizzleMfaRepository },
    {
      provide: MFA_CRYPTO,
      inject: [ConfigService],
      useFactory: (config: ConfigService) => new MfaCryptoService(config),
    },
    {
      provide: AdministratorMfa,
      inject: [MFA_STORE, MFA_CRYPTO, TOKEN_SERVICE],
      useFactory: (store: MfaStore, crypto: MfaCrypto, tokens: TokenService) =>
        new AdministratorMfa(store, crypto, tokens),
    },
    {
      provide: TOKEN_SERVICE,
      inject: [JwtService, ConfigService, SESSION_STORE],
      useFactory: (
        jwt: JwtService,
        config: ConfigService,
        sessions: SessionStore,
      ): TokenService =>
        new JwtTokenService(jwt, readAuthConfig(config), sessions),
    },
    {
      provide: LoginUseCase,
      inject: [
        USER_REPOSITORY,
        PASSWORD_HASHER,
        TOKEN_SERVICE,
        AdministratorMfa,
        LOGIN_PROTECTION,
      ],
      useFactory: async (
        users: UserRepository,
        passwords: PasswordHasher,
        tokens: TokenService,
        administratorMfa: AdministratorMfa,
        protection: LoginProtection,
      ) => {
        const dummyHash = await passwords.hash(
          randomBytes(32).toString('base64url'),
        );
        return new LoginUseCase(
          users,
          passwords,
          tokens,
          dummyHash,
          administratorMfa,
          protection,
        );
      },
    },
    {
      provide: GetCurrentUserUseCase,
      inject: [USER_REPOSITORY],
      useFactory: (users: UserRepository) => new GetCurrentUserUseCase(users),
    },
    JwtAuthGuard,
    {
      provide: APP_PIPE,
      useFactory: () =>
        new ValidationPipe({
          transform: true,
          whitelist: true,
          forbidNonWhitelisted: true,
          forbidUnknownValues: true,
          exceptionFactory: () =>
            new BadRequestException('Invalid request data'),
        }),
    },
  ],
})
export class AuthModule implements NestModule {
  configure(consumer: MiddlewareConsumer) {
    consumer
      .apply((_request: Request, response: Response, next: NextFunction) => {
        response.setHeader('Cache-Control', 'no-store');
        next();
      })
      .forRoutes(
        AuthController,
        MfaController,
        SessionController,
        PasswordController,
        AccessController,
        AdministrationController,
        PersonalController,
        DirectoryController,
        AccountsController,
      );
  }
}
