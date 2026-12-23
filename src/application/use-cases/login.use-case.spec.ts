import { MalformedPasswordHashError } from '../ports/password-hasher.port';
import type { User } from '../../domain/entities/user.entity';
import { InvalidCredentialsError, LoginUseCase } from './login.use-case';
import { MfaError } from './administrator-mfa.use-case';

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
  const begin = jest.fn();
  const recover = jest.fn();
  const subject = new LoginUseCase(
    { findByCompanyUserId, findById: jest.fn() },
    { verify, hash: jest.fn() },
    { issue, verify: jest.fn() },
    'dummy hash',
    { begin, recover },
  );

  beforeEach(() => {
    findByCompanyUserId.mockReset();
    verify.mockReset();
    issue.mockClear();
    begin.mockReset();
    recover.mockReset();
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

  it.each(['SUPERVISOR', 'DISEASE_EXPERT', 'REPORTING_USER'] as const)(
    'issues an immediate web session for %s without invoking MFA',
    async (role) => {
      findByCompanyUserId.mockResolvedValue({ ...account, role });
      verify.mockResolvedValue(true);
      await expect(subject.execute('Research-17', 'example', undefined, 'web')).resolves.toMatchObject({
        accessToken: 'example-token',
        user: { role },
      });
      expect(issue).toHaveBeenCalledWith(account.id, role, 1);
      expect(begin).not.toHaveBeenCalled();
    },
  );

  it('requires an Administrator enrollment grant before creating a pending enrollment', async () => {
    findByCompanyUserId.mockResolvedValue({ ...account, role: 'ADMINISTRATOR' });
    verify.mockResolvedValue(true);
    begin.mockRejectedValue(new MfaError('MFA_ENROLLMENT_AUTHORIZATION_REQUIRED'));
    await expect(subject.execute('Research-17', 'example', undefined, 'web')).rejects.toMatchObject({
      code: 'MFA_ENROLLMENT_AUTHORIZATION_REQUIRED',
    });
    expect(issue).not.toHaveBeenCalled();
    expect(begin).toHaveBeenCalledWith(account.id, account.authorizationVersion, undefined);
  });

  it('returns the Administrator MFA challenge without issuing a token', async () => {
    const challenge = { status: 'mfa_required', challenge: { challengeId: 'opaque-challenge' } };
    findByCompanyUserId.mockResolvedValue({ ...account, role: 'ADMINISTRATOR' });
    verify.mockResolvedValue(true);
    begin.mockResolvedValue(challenge);
    await expect(subject.execute('Research-17', 'example')).resolves.toEqual(challenge);
    expect(issue).not.toHaveBeenCalled();
  });

  it('permits Field Worker mobile login without MFA, but rejects web login', async () => {
    findByCompanyUserId.mockResolvedValue({ ...account, role: 'FIELD_WORKER' });
    verify.mockResolvedValue(true);
    await expect(subject.execute('Research-17', 'example', undefined, 'mobile')).resolves.toMatchObject({
      accessToken: 'example-token',
      user: { role: 'FIELD_WORKER' },
    });
    expect(issue).toHaveBeenCalledWith(account.id, 'FIELD_WORKER', 1);
    expect(begin).not.toHaveBeenCalled();

    issue.mockClear();
    await expect(subject.execute('Research-17', 'example', undefined, 'web')).rejects.toBeInstanceOf(InvalidCredentialsError);
    expect(issue).not.toHaveBeenCalled();
  });

  it('rejects Administrator mobile login without issuing a token or MFA challenge', async () => {
    findByCompanyUserId.mockResolvedValue({ ...account, role: 'ADMINISTRATOR' });
    verify.mockResolvedValue(true);
    await expect(subject.execute('Research-17', 'example', undefined, 'mobile')).rejects.toBeInstanceOf(InvalidCredentialsError);
    expect(begin).not.toHaveBeenCalled();
    expect(issue).not.toHaveBeenCalled();
  });

  it('does not let non-Administrators use Administrator MFA recovery', async () => {
    findByCompanyUserId.mockResolvedValue(account);
    verify.mockResolvedValue(true);
    await expect(subject.recover('Research-17', 'example', 'recovery-code')).rejects.toBeInstanceOf(
      InvalidCredentialsError,
    );
    expect(recover).not.toHaveBeenCalled();
    expect(issue).not.toHaveBeenCalled();
  });

  it('returns an enrollment requirement after Administrator MFA recovery, never a password-only session', async () => {
    const enrollment = {
      status: 'mfa_enrollment_required',
      enrollment: { enrollmentId: 'opaque-enrollment' },
    };
    findByCompanyUserId.mockResolvedValue({ ...account, role: 'ADMINISTRATOR' });
    verify.mockResolvedValue(true);
    recover.mockResolvedValue(enrollment);
    await expect(subject.recover('Research-17', 'example', 'recovery-code')).resolves.toEqual(
      enrollment,
    );
    expect(recover).toHaveBeenCalledWith(
      account.id,
      account.authorizationVersion,
      'recovery-code',
    );
    expect(issue).not.toHaveBeenCalled();
  });

  it.each(['SUPERVISOR', 'DISEASE_EXPERT', 'REPORTING_USER', 'FIELD_WORKER', 'ADMINISTRATOR'] as const)(
    'rejects incorrect credentials for %s',
    async (role) => {
      findByCompanyUserId.mockResolvedValue({ ...account, role });
      verify.mockResolvedValue(false);
      await expect(subject.execute('Research-17', 'incorrect')).rejects.toBeInstanceOf(InvalidCredentialsError);
      expect(issue).not.toHaveBeenCalled();
      expect(begin).not.toHaveBeenCalled();
    },
  );
});
