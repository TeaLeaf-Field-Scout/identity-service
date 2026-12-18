import {
  type CanActivate,
  type ExecutionContext,
  Inject,
  Injectable,
  ServiceUnavailableException,
  UnauthorizedException,
} from '@nestjs/common';
import type { Request } from 'express';
import {
  TOKEN_SERVICE,
  type TokenService,
} from '../../application/ports/token-service.port';
import { GetCurrentUserUseCase } from '../../application/use-cases/get-current-user.use-case';
import type { PublicUser } from '../../domain/entities/user.entity';
import { MFA_STORE, type MfaStore } from '../../application/ports/mfa.port';

export type AuthenticatedRequest = Request & {
  currentUser: PublicUser;
  sessionId: string;
};

@Injectable()
export class JwtAuthGuard implements CanActivate {
  constructor(
    @Inject(TOKEN_SERVICE) private readonly tokens: TokenService,
    private readonly currentUser: GetCurrentUserUseCase,
    @Inject(MFA_STORE) private readonly mfa: MfaStore,
  ) {}

  async canActivate(context: ExecutionContext) {
    const request = context.switchToHttp().getRequest<AuthenticatedRequest>();
    const match =
      /^Bearer ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/i.exec(
        request.headers.authorization ?? '',
      );
    if (!match) throw new UnauthorizedException();

    let user: PublicUser | undefined;
    try {
      const claims = await this.tokens.verify(match[1]);
      if (claims) {
        request.sessionId = claims.sessionId;
        user = await this.currentUser.execute(claims.id);
        if (user && (user.role === 'FIELD_WORKER') !== claims.mobile)
          user = undefined;
        if (
          user?.role === 'ADMINISTRATOR' &&
          (claims.mfaVersion === undefined ||
            claims.mfaVersion !== (await this.mfa.currentVersion(claims.id)))
        )
          user = undefined;
      }
    } catch {
      throw new ServiceUnavailableException('Authentication unavailable');
    }
    if (!user) throw new UnauthorizedException();

    request.currentUser = user;
    return true;
  }
}
