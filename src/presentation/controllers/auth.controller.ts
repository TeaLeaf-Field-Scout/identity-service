import {
  Body,
  Controller,
  Get,
  Header,
  HttpCode,
  Post,
  Req,
  UseGuards,
} from '@nestjs/common';
import {
  ApiBearerAuth,
  ApiExtraModels,
  ApiResponse,
  ApiTags,
  getSchemaPath,
} from '@nestjs/swagger';
import { ThrottlerGuard } from '@nestjs/throttler';
import { LoginUseCase } from '../../application/use-cases/login.use-case';
import { LoginResponseDto, PublicUserDto } from '../dto/login-response.dto';
import {
  MfaChallengeResponse,
  MfaEnrollmentResponse,
  MfaErrorResponse,
  MfaLoginDto,
} from '../dto/mfa.dto';
import { authFailure } from './mfa-errors';
import {
  JwtAuthGuard,
  type AuthenticatedRequest,
} from '../guards/jwt-auth.guard';

@ApiTags('Authentication')
@ApiExtraModels(LoginResponseDto, MfaChallengeResponse, MfaEnrollmentResponse)
@Controller('api/v1/auth')
export class AuthController {
  constructor(private readonly loginUser: LoginUseCase) {}

  @Post('login')
  @HttpCode(200)
  @Header('Cache-Control', 'no-store')
  @UseGuards(ThrottlerGuard)
  @ApiResponse({
    status: 200,
    schema: {
      oneOf: [
        LoginResponseDto,
        MfaChallengeResponse,
        MfaEnrollmentResponse,
      ].map((type) => ({ $ref: getSchemaPath(type) })),
    },
  })
  @ApiResponse({ status: 403, type: MfaErrorResponse })
  @ApiResponse({ status: 400, description: 'Invalid request data' })
  @ApiResponse({ status: 401, description: 'Invalid credentials' })
  @ApiResponse({ status: 429, description: 'Too many login attempts' })
  @ApiResponse({ status: 503, description: 'Authentication unavailable' })
  login(@Body() input: MfaLoginDto) {
    return this.loginUser
      .execute(
        input.companyUserId,
        input.password,
        input.enrollmentAuthorization,
        input.application,
      )
      .catch(authFailure);
  }

  @Get('me')
  @Header('Cache-Control', 'no-store')
  @UseGuards(JwtAuthGuard)
  @ApiBearerAuth()
  @ApiResponse({ status: 200, type: PublicUserDto })
  @ApiResponse({
    status: 401,
    description: 'Invalid token or unavailable account',
  })
  @ApiResponse({ status: 503, description: 'Authentication unavailable' })
  me(@Req() request: AuthenticatedRequest): PublicUserDto {
    return request.currentUser;
  }
}
