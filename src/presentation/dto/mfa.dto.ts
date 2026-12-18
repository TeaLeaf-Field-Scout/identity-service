import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import { IsIn, IsString, Matches, ValidateIf } from 'class-validator';
import { LoginDto } from './login.dto';
import { LoginResponseDto } from './login-response.dto';

const opaque = /^[A-Za-z0-9_-]{43}$/;
const totp = /^[0-9]{6}$/;

export class MfaLoginDto extends LoginDto {
  @ApiPropertyOptional({ enum: ['web', 'mobile'], default: 'web' })
  @IsIn(['web', 'mobile'])
  application: 'web' | 'mobile' = 'web';
  @ApiPropertyOptional({ writeOnly: true, pattern: opaque.source })
  @ValidateIf((_object: unknown, value: unknown) => value !== undefined)
  @IsString()
  @Matches(opaque)
  enrollmentAuthorization?: string;
}

export class MfaVerifyDto {
  @ApiProperty({ writeOnly: true, pattern: opaque.source })
  @IsString()
  @Matches(opaque)
  challengeId!: string;

  @ApiProperty({ writeOnly: true, pattern: totp.source })
  @IsString()
  @Matches(totp)
  code!: string;
}

export class MfaEnrollmentDto {
  @ApiProperty({ writeOnly: true, pattern: opaque.source })
  @IsString()
  @Matches(opaque)
  enrollmentId!: string;
}

export class MfaConfirmDto extends MfaEnrollmentDto {
  @ApiProperty({ writeOnly: true, pattern: totp.source })
  @IsString()
  @Matches(totp)
  code!: string;
}

export class MfaRecoveryDto extends LoginDto {
  @ApiProperty({ writeOnly: true, pattern: opaque.source })
  @IsString()
  @Matches(opaque)
  recoveryCode!: string;
}

export class MfaChallengeResponse {
  @ApiProperty({ enum: ['mfa_required'] })
  status!: 'mfa_required';
  @ApiProperty({ example: { challengeId: '<opaque-reference>' } })
  challenge!: { challengeId: string };
}

export class MfaEnrollmentResponse {
  @ApiProperty({ enum: ['mfa_enrollment_required'] })
  status!: 'mfa_enrollment_required';
  @ApiProperty({ example: { enrollmentId: '<opaque-reference>' } })
  enrollment!: { enrollmentId: string };
}

export class MfaSetupResponse {
  @ApiProperty({ type: String, nullable: true })
  qrCodeImage!: string | null;
  @ApiProperty({ type: String, nullable: true })
  setupKey!: string | null;
  @ApiProperty({ type: String, nullable: true })
  accountLabel!: string | null;
}

export class MfaConfirmationResponse {
  @ApiProperty({ type: LoginResponseDto })
  session!: LoginResponseDto;
  @ApiProperty({ type: [String] })
  recoveryCodes!: string[];
}

export class MfaErrorResponse {
  @ApiProperty({
    example: {
      code: 'MFA_CODE_REJECTED',
      message: 'The verification code was not accepted.',
      correlationId: '<request-id>',
    },
  })
  error!: { code: string; message: string; correlationId: string };
}
