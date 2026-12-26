import { ContextResult, Decision } from '../dto/identity-responses';
import { randomUUID, timingSafeEqual } from 'node:crypto';
import {
  Body,
  Controller,
  Get,
  HttpCode,
  Post,
  Req,
  UseGuards,
  Injectable,
  Logger,
  ForbiddenException,
  ServiceUnavailableException,
  type ExecutionContext,
} from '@nestjs/common';
import {
  ApiBearerAuth,
  ApiHeader,
  ApiOkResponse,
  ApiResponse,
  ApiProperty,
  ApiTags,
} from '@nestjs/swagger';
import { ConfigService } from '@nestjs/config';
import { IsIn, IsUUID } from 'class-validator';
import type { Request } from 'express';
import { isReviewKey, reviewKeys } from '../../domain/permissions';
import { Authorization } from '../../application/use-cases/authorization';
import {
  JwtAuthGuard,
  type AuthenticatedRequest,
} from '../guards/jwt-auth.guard';
import { authFailure } from './mfa-errors';
export const principal = (req: AuthenticatedRequest) => ({
  userId: req.currentUser.id,
  sessionId: req.sessionId,
});
class Evaluation {
  @ApiProperty({ enum: [...reviewKeys] }) @IsIn(reviewKeys) permission!: string;
  @ApiProperty() @IsUUID() estateId!: string;
  @ApiProperty() @IsUUID() divisionId!: string;
  @ApiProperty() @IsUUID() workspaceEstateId!: string;
  @ApiProperty() @IsUUID() workspaceDivisionId!: string;
}
@Injectable()
export class ReviewGuard {
  private readonly key?: string;
  private readonly audit = new Logger(ReviewGuard.name);
  constructor(private readonly config: ConfigService) {
    const key = config.get<string>('REVIEW_SERVICE_KEY');
    if (!key) return;
    if (
      !/^[\w-]{43}$/.test(key) ||
      Buffer.from(key, 'base64url').toString('base64url') !== key ||
      new Set(key).size < 16 ||
      key === config.get('JWT_SECRET') ||
      key === config.get('MFA_PROOF_DIGEST_KEY') ||
      config.get<string>('MFA_ENCRYPTION_KEYS')?.includes(key)
    )
      throw new Error('Invalid Review key');
    this.key = key;
  }
  canActivate(ctx: ExecutionContext) {
    const req = ctx.switchToHttp().getRequest<Request>();
    // Audit the final HTTP outcome, including failures in later guards and pipes.
    // Never record raw request input, correlation headers, session IDs or keys.
    const response = req.res;
    let authenticated = false;
    const body: unknown = req.body;
    const requested =
      body && typeof body === 'object' && 'permission' in body
        ? body.permission
        : undefined;
    const permission = isReviewKey(requested) ? requested : undefined;
    const eventId = randomUUID();
    response?.once('finish', () => {
      const status = response.statusCode;
      const outcome = !this.key
        ? 'disabled'
        : !authenticated
          ? 'service_rejected'
          : status === 200
            ? 'allowed'
            : status === 401
              ? 'invalid_session'
              : status === 400
                ? 'invalid_request'
                : status === 403
                  ? 'denied'
                  : 'unavailable';
      this.audit.log({
        event: 'review_evaluation',
        eventId,
        status,
        outcome,
        caller: authenticated ? 'Review' : 'unverified',
        permission: authenticated ? permission : undefined,
      });
    });
    if (!this.key)
      throw new ServiceUnavailableException('Review integration disabled');
    const value = req.get('X-Review-Service-Key') ?? '';
    const transport =
      this.config.get('NODE_ENV') === 'production'
        ? req.secure
        : ['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(
            req.socket.remoteAddress ?? '',
          );
    if (
      !transport ||
      !/^[-\w]{43}$/.test(value) ||
      !timingSafeEqual(Buffer.from(value), Buffer.from(this.key))
    )
      throw new ForbiddenException();
    authenticated = true;
    return true;
  }
}
@ApiResponse({ status: 401, description: 'Invalid session' })
@ApiResponse({ status: 403, description: 'Insufficient authority' })
@ApiResponse({ status: 503, description: 'Dependency unavailable' })
@ApiTags('Authorization')
@ApiBearerAuth()
@Controller('api/v1')
export class AccessController {
  constructor(private readonly auth: Authorization) {}
  @Get('auth/authorization-context')
  @UseGuards(JwtAuthGuard)
  @ApiOkResponse({ type: ContextResult })
  context(@Req() req: AuthenticatedRequest) {
    return this.auth.context(principal(req)).catch(authFailure);
  }
  @Post('internal/authorization/evaluate')
  @HttpCode(200)
  @UseGuards(ReviewGuard, JwtAuthGuard)
  @ApiHeader({ name: 'X-Review-Service-Key', required: true })
  @ApiOkResponse({ type: Decision })
  async evaluate(@Req() req: AuthenticatedRequest, @Body() body: Evaluation) {
    const result = await this.auth
      .evaluate(principal(req), body.permission, body, {
        estateId: body.workspaceEstateId,
        divisionId: body.workspaceDivisionId,
      })
      .catch(authFailure);
    if (!result) throw new ForbiddenException();
    return result;
  }
}
