import {
  Body,
  Controller,
  HttpCode,
  Post,
  Req,
  UseGuards,
} from '@nestjs/common';
import {
  InvitationResult,
  RecoveryResult,
  ResetResult,
} from '../dto/identity-responses';
import {
  ApiOkResponse,
  ApiResponse,
  ApiBearerAuth,
  ApiProperty,
  ApiTags,
} from '@nestjs/swagger';
import { ThrottlerGuard } from '@nestjs/throttler';
import {
  IsString,
  Matches,
  Length,
  MaxLength,
  NotContains,
} from 'class-validator';
import { Passwords } from '../../application/use-cases/passwords';
import {
  JwtAuthGuard,
  type AuthenticatedRequest,
} from '../guards/jwt-auth.guard';
import { authFailure } from './mfa-errors';
const opaque = /^[A-Za-z0-9_-]{43}$/;
class Forgot {
  @ApiProperty()
  @IsString()
  @MaxLength(64)
  @Matches(/\S/u)
  @NotContains('\0')
  companyUserId!: string;
}
class Verify {
  @ApiProperty() @Matches(opaque) recoveryId!: string;
  @ApiProperty({ writeOnly: true }) @Matches(/^\d{6}$/) code!: string;
}
class Password {
  @ApiProperty({ minLength: 12, maxLength: 256, writeOnly: true })
  @IsString()
  @Length(12, 256)
  newPassword!: string;
}
class Reset extends Password {
  @ApiProperty({ writeOnly: true }) @Matches(opaque) resetToken!: string;
}
class Invitation {
  @ApiProperty({ writeOnly: true }) @Matches(opaque) activationToken!: string;
}
class Complete extends Password {
  @ApiProperty({ writeOnly: true }) @Matches(opaque) activationToken!: string;
}
class Change extends Password {
  @ApiProperty({ writeOnly: true })
  @IsString()
  @Length(1, 256)
  currentPassword!: string;
}
@ApiResponse({ status: 400, description: 'Invalid request' })
@ApiResponse({ status: 401, description: 'Invalid or expired authorization' })
@ApiResponse({ status: 429, description: 'Attempt budget exceeded' })
@ApiResponse({ status: 503, description: 'Dependency unavailable' })
@ApiTags('Passwords and activation')
@Controller('api/v1/auth')
@UseGuards(ThrottlerGuard)
export class PasswordController {
  constructor(private readonly passwords: Passwords) {}
  @Post('activation/verify')
  @HttpCode(200)
  @ApiOkResponse({ type: InvitationResult })
  inspect(@Body() body: Invitation) {
    return this.passwords.inspect(body.activationToken).catch(authFailure);
  }
  @Post('activation/complete')
  @HttpCode(200)
  @ApiOkResponse({
    schema: {
      type: 'object',
      properties: { status: { type: 'string', enum: ['activated'] } },
    },
  })
  complete(@Body() body: Complete) {
    return this.passwords
      .finish('activation', body.activationToken, body.newPassword)
      .catch(authFailure);
  }
  @Post('password/forgot')
  @HttpCode(200)
  @ApiOkResponse({ type: RecoveryResult })
  forgot(@Body() body: Forgot) {
    return this.passwords.forgot(body.companyUserId).catch(authFailure);
  }
  @Post('password/recovery/verify')
  @HttpCode(200)
  @ApiOkResponse({ type: ResetResult })
  verify(@Body() body: Verify) {
    return this.passwords.verify(body.recoveryId, body.code).catch(authFailure);
  }
  @Post('password/reset')
  @HttpCode(204)
  reset(@Body() body: Reset) {
    return this.passwords
      .finish('reset', body.resetToken, body.newPassword)
      .catch(authFailure);
  }
  @Post('password/change')
  @HttpCode(204)
  @ApiBearerAuth()
  @UseGuards(JwtAuthGuard)
  change(@Req() req: AuthenticatedRequest, @Body() body: Change) {
    return this.passwords
      .change(
        req.currentUser.companyUserId,
        req.currentUser.id,
        req.sessionId,
        body.currentPassword,
        body.newPassword,
      )
      .catch(authFailure);
  }
}
