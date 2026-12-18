import { randomUUID } from 'node:crypto';
import {
  HttpException,
  ServiceUnavailableException,
  UnauthorizedException,
} from '@nestjs/common';
import {
  MfaError,
  type MfaCode,
} from '../../application/use-cases/administrator-mfa.use-case';
import { InvalidCredentialsError } from '../../application/use-cases/login.use-case';

const failures: Record<
  Exclude<MfaCode, 'INVALID_CREDENTIALS'>,
  [number, string]
> = {
  MFA_ENROLLMENT_AUTHORIZATION_REQUIRED: [
    403,
    'Independent enrollment authorization is required.',
  ],
  MFA_CHALLENGE_EXPIRED: [
    410,
    'The verification session is no longer available.',
  ],
  MFA_CODE_REJECTED: [401, 'The verification code was not accepted.'],
  TOO_MANY_ATTEMPTS: [429, 'Too many verification attempts.'],
};

export function authFailure(error: unknown): never {
  if (
    error instanceof InvalidCredentialsError ||
    (error instanceof MfaError && error.code === 'INVALID_CREDENTIALS')
  ) {
    throw new UnauthorizedException({
      statusCode: 401,
      message: 'Invalid credentials',
    });
  }
  if (error instanceof MfaError && error.code !== 'INVALID_CREDENTIALS') {
    const [status, message] = failures[error.code];
    throw new HttpException(
      { error: { code: error.code, message, correlationId: randomUUID() } },
      status,
    );
  }
  throw new ServiceUnavailableException('Authentication unavailable');
}
