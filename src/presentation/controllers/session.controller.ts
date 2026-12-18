import {
  Controller,
  Delete,
  Get,
  HttpCode,
  Inject,
  Param,
  ParseUUIDPipe,
  Post,
  Req,
  UseGuards,
} from '@nestjs/common';
import {
  ApiBearerAuth,
  ApiNoContentResponse,
  ApiOkResponse,
  ApiTags,
} from '@nestjs/swagger';
import {
  SESSION_STORE,
  type SessionStore,
} from '../../application/ports/session.port';
import {
  JwtAuthGuard,
  type AuthenticatedRequest,
} from '../guards/jwt-auth.guard';
import { authFailure } from './mfa-errors';
@Controller('api/v1/auth')
@ApiTags('Sessions')
@ApiBearerAuth()
@UseGuards(JwtAuthGuard)
export class SessionController {
  constructor(@Inject(SESSION_STORE) private readonly sessions: SessionStore) {}
  @Get('sessions')
  @ApiOkResponse({
    schema: {
      type: 'array',
      items: {
        type: 'object',
        properties: {
          id: { type: 'string', format: 'uuid' },
          createdAt: { type: 'string', format: 'date-time' },
          expiresAt: { type: 'string', format: 'date-time' },
        },
      },
    },
  })
  list(@Req() req: AuthenticatedRequest) {
    return this.sessions.list(req.currentUser.id).catch(authFailure);
  }
  @Post('logout')
  @HttpCode(204)
  @ApiNoContentResponse()
  logout(@Req() req: AuthenticatedRequest) {
    return this.sessions
      .revoke(req.currentUser.id, req.sessionId)
      .catch(authFailure);
  }
  @Post('logout-all')
  @HttpCode(204)
  @ApiNoContentResponse()
  all(@Req() req: AuthenticatedRequest) {
    return this.sessions.revoke(req.currentUser.id).catch(authFailure);
  }
  @Delete('sessions/:sessionId')
  @HttpCode(204)
  @ApiNoContentResponse()
  revoke(
    @Req() req: AuthenticatedRequest,
    @Param('sessionId', ParseUUIDPipe) id: string,
  ) {
    return this.sessions.revoke(req.currentUser.id, id).catch(authFailure);
  }
}
