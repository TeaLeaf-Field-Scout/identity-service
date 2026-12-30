import { SecurityNotices } from '../../infrastructure/delivery/security-notices';
import { Body, Controller, HttpCode, Post, UseGuards } from '@nestjs/common';
import { ApiResponse, ApiTags } from '@nestjs/swagger';
import { ThrottlerGuard } from '@nestjs/throttler';
import { AdministratorMfa } from '../../application/use-cases/administrator-mfa.use-case';
import { LoginUseCase } from '../../application/use-cases/login.use-case';
import { LoginResponseDto } from '../dto/login-response.dto';
import {
  MfaConfirmationResponse,
  MfaConfirmDto,
  MfaEnrollmentDto,
  MfaEnrollmentResponse,
  MfaErrorResponse,
  MfaRecoveryDto,
  MfaSetupResponse,
  MfaVerifyDto,
} from '../dto/mfa.dto';
import { authFailure } from './mfa-errors';

@ApiTags('Administrator MFA')
@ApiResponse({ status: 400, description: 'Invalid request data' })
@ApiResponse({
  status: 401,
  type: MfaErrorResponse,
  description: 'Verification or recovery credentials rejected',
})
@ApiResponse({ status: 410, type: MfaErrorResponse })
@ApiResponse({
  status: 429,
  type: MfaErrorResponse,
  description: 'Attempt budget or IP throttle exceeded',
})
@ApiResponse({ status: 503, description: 'Authentication unavailable' })
@Controller('api/v1/auth/mfa')
@UseGuards(ThrottlerGuard)
export class MfaController {
  constructor(
    private readonly mfa: AdministratorMfa,
    private readonly login: LoginUseCase,
    private readonly notices: SecurityNotices,
  ) {}

  @Post('verify')
  @HttpCode(200)
  @ApiResponse({ status: 200, type: LoginResponseDto })
  verify(@Body() body: MfaVerifyDto) {
    return this.mfa.verify(body.challengeId, body.code).catch(authFailure);
  }

  @Post('enrollment/start')
  @HttpCode(200)
  @ApiResponse({ status: 200, type: MfaSetupResponse })
  start(@Body() body: MfaEnrollmentDto) {
    return this.mfa.startEnrollment(body.enrollmentId).catch(authFailure);
  }

  @Post('enrollment/confirm')
  @HttpCode(200)
  @ApiResponse({ status: 200, type: MfaConfirmationResponse })
  confirm(@Body() body: MfaConfirmDto) {
    return this.mfa
      .confirmEnrollment(body.enrollmentId, body.code)
      .then(async (result) => {
        await this.notices.committed(result.session.user.id, 'mfa_enrolled');
        return result;
      })
      .catch(authFailure);
  }

  @Post('recover')
  @HttpCode(200)
  @ApiResponse({ status: 200, type: MfaEnrollmentResponse })
  recover(@Body() body: MfaRecoveryDto) {
    return this.login
      .recover(body.companyUserId, body.password, body.recoveryCode)
      .catch(authFailure);
  }
}
