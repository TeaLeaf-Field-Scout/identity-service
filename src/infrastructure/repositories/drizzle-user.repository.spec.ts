import { drizzle } from 'drizzle-orm/node-postgres';
import type { Pool } from 'pg';
import * as schema from '../database/schema';
import { DrizzleUserRepository } from './drizzle-user.repository';

describe(DrizzleUserRepository.name, () => {
  const row = [
    '00000000-0000-4000-8000-000000000001',
    'Example-1',
    'Example User',
    'hash',
    'FIELD_WORKER',
    true,
    1,
  ];
  const query = jest.fn().mockResolvedValue({ rows: [row] });
  const repository = new DrizzleUserRepository(
    drizzle({ client: { query } as unknown as Pool, schema }),
  );

  const expected = {
    id: row[0],
    companyUserId: row[1],
    fullName: row[2],
    passwordHash: row[3],
    role: row[4],
    isActive: row[5],
    authorizationVersion: 1,
  };

  it('maps a Company User ID and binds it to the Drizzle query', async () => {
    await expect(repository.findByCompanyUserId('Example-1')).resolves.toEqual(
      expected,
    );
    expect(query).toHaveBeenLastCalledWith(
      expect.objectContaining({
        text: expect.stringContaining('where "users"."company_user_id" = $1'),
      }),
      ['Example-1', 1],
    );
  });

  it('maps an internal UUID and binds it to the Drizzle query', async () => {
    await expect(repository.findById(String(row[0]))).resolves.toEqual(
      expected,
    );
    expect(query).toHaveBeenLastCalledWith(
      expect.objectContaining({
        text: expect.stringContaining('where "users"."id" = $1'),
      }),
      [row[0], 1],
    );
  });
});
