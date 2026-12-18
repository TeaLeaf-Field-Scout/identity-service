import { MalformedPasswordHashError } from '../../application/ports/password-hasher.port';
import { Argon2PasswordService } from './argon2-password.service';

describe(Argon2PasswordService.name, () => {
  const service = new Argon2PasswordService();
  const password = '  password with spaces  ';

  it('uses salted Argon2id and verifies the exact password', async () => {
    const first = await service.hash(password);
    const second = await service.hash(password);
    expect(first).toMatch(/^\$argon2id\$v=19\$m=65536,t=3,p=1\$/);
    expect(second).not.toEqual(first);
    await expect(service.verify(first, password)).resolves.toBe(true);
    await expect(service.verify(first, password.trim())).resolves.toBe(false);
  });

  it('classifies malformed stored data separately from a password mismatch', async () => {
    await expect(service.verify('malformed', password)).rejects.toBeInstanceOf(
      MalformedPasswordHashError,
    );
  });
});
