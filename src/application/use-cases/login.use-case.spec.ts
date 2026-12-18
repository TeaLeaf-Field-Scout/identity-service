import { MalformedPasswordHashError } from '../ports/password-hasher.port';
import type { User } from '../../domain/entities/user.entity';
import { InvalidCredentialsError, LoginUseCase } from './login.use-case';

const account: User = {
  id: '00000000-0000-4000-8000-000000000001',
  companyUserId: 'Research-17',
  fullName: 'Example user',
  role: 'SUPERVISOR',
  passwordHash: 'stored hash',
  isActive: true,
  authorizationVersion: 1,
};

describe(LoginUseCase.name, () => {
  const findByCompanyUserId = jest.fn<Promise<User | undefined>, [string]>();
  const verify = jest.fn<Promise<boolean>, [string, string]>();
  const result = {
    accessToken: 'example-token',
    tokenType: 'Bearer' as const,
    expiresIn: 60,
  };
  const issue = jest.fn().mockResolvedValue(result);
  const subject = new LoginUseCase(
    { findByCompanyUserId, findById: jest.fn() },
    { verify, hash: jest.fn() },
    { issue, verify: jest.fn() },
    'dummy hash',
  );

  beforeEach(() => {
    findByCompanyUserId.mockReset();
    verify.mockReset();
    issue.mockClear();
  });

  it('issues a subject-bound token and returns only permitted user fields', async () => {
    findByCompanyUserId.mockResolvedValue(account);
    verify.mockResolvedValue(true);
    await expect(
      subject.execute('Research-17', '  example  '),
    ).resolves.toEqual({
      ...result,
      user: {
        id: account.id,
        companyUserId: account.companyUserId,
        fullName: account.fullName,
        role: account.role,
      },
    });
    expect(verify).toHaveBeenCalledWith('stored hash', '  example  ');
    expect(issue).toHaveBeenCalledWith(account.id, account.role, 1);
  });

  it.each([
    ['incorrect password', account, false, 'stored hash'],
    ['unknown user', undefined, false, 'dummy hash'],
    ['inactive user', { ...account, isActive: false }, true, 'stored hash'],
  ] as const)(
    'rejects %s without issuing a token',
    async (_label, user, matches, hash) => {
      findByCompanyUserId.mockResolvedValue(user);
      verify.mockResolvedValue(matches);
      await expect(
        subject.execute('Research-17', 'example'),
      ).rejects.toBeInstanceOf(InvalidCredentialsError);
      expect(verify).toHaveBeenCalledWith(hash, 'example');
      expect(issue).not.toHaveBeenCalled();
    },
  );

  it('performs dummy verification for a malformed stored hash', async () => {
    findByCompanyUserId.mockResolvedValue(account);
    verify
      .mockRejectedValueOnce(new MalformedPasswordHashError())
      .mockResolvedValueOnce(false);
    await expect(
      subject.execute('Research-17', 'example'),
    ).rejects.toBeInstanceOf(InvalidCredentialsError);
    expect(verify).toHaveBeenLastCalledWith('dummy hash', 'example');
    expect(issue).not.toHaveBeenCalled();
  });

  it('preserves infrastructure failures for the HTTP boundary to classify', async () => {
    const failure = new Error('database unavailable');
    findByCompanyUserId.mockRejectedValue(failure);
    await expect(subject.execute('Research-17', 'example')).rejects.toBe(
      failure,
    );
    expect(issue).not.toHaveBeenCalled();
  });
});
