import { UnauthorizedException } from '@nestjs/common';
import type { ExecutionContext } from '@nestjs/common';
import type { TokenService } from '../../application/ports/token-service.port';
import { GetCurrentUserUseCase } from '../../application/use-cases/get-current-user.use-case';
import type { MfaStore } from '../../application/ports/mfa.port';
import { JwtAuthGuard } from './jwt-auth.guard';

const admin = {
  id: '00000000-0000-4000-8000-000000000001',
  companyUserId: 'USR-100',
  fullName: 'Administrator Example',
  role: 'ADMINISTRATOR' as const,
};

function context(authorization: string): ExecutionContext {
  return {
    switchToHttp: () => ({
      getRequest: () => ({ headers: { authorization } }),
    }),
  } as ExecutionContext;
}

describe(JwtAuthGuard.name, () => {
  it('rejects an existing web session when its user is promoted to Administrator', async () => {
    const currentVersion = jest.fn()
    const tokens: TokenService = {
      issue: jest.fn(),
      verify: jest.fn().mockResolvedValue({
        id: admin.id,
        mobile: false,
        sessionId: 'session-id',
      }),
    }
    const currentUser = {
      execute: jest.fn().mockResolvedValue(admin),
    } as unknown as GetCurrentUserUseCase
    const mfa: MfaStore = {
      userForAttempt: jest.fn(),
      currentVersion,
      withAdministrator: jest.fn(),
    }
    const guard = new JwtAuthGuard(tokens, currentUser, mfa)

    await expect(guard.canActivate(context('Bearer header.payload.signature'))).rejects.toBeInstanceOf(
      UnauthorizedException,
    )
    expect(currentVersion).not.toHaveBeenCalled()
  })

  it('accepts an Administrator session only when its MFA version is current', async () => {
    const currentVersion = jest.fn().mockResolvedValue(4)
    const tokens: TokenService = {
      issue: jest.fn(),
      verify: jest.fn().mockResolvedValue({
        id: admin.id,
        mobile: false,
        sessionId: 'session-id',
        mfaVersion: 4,
      }),
    }
    const currentUser = {
      execute: jest.fn().mockResolvedValue(admin),
    } as unknown as GetCurrentUserUseCase
    const mfa: MfaStore = {
      userForAttempt: jest.fn(),
      currentVersion,
      withAdministrator: jest.fn(),
    }
    const guard = new JwtAuthGuard(tokens, currentUser, mfa)

    await expect(guard.canActivate(context('Bearer header.payload.signature'))).resolves.toBe(true)
    expect(currentVersion).toHaveBeenCalledWith(admin.id)
  })
})
