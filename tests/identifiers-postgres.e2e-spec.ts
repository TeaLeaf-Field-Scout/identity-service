import { OrganizationDirectory } from '../src/infrastructure/repositories/organization-directory';
import { eq } from 'drizzle-orm';
import { drizzle } from 'drizzle-orm/node-postgres';
import { Client } from 'pg';
import * as schema from '../src/infrastructure/database/schema';
import { DrizzleIdentifierDirectory } from '../src/infrastructure/repositories/drizzle-identifiers.repository';
import {
  PublicIdentifiers,
  UnresolvedIdentifier,
  subjectV2,
  pairV2,
} from '../src/application/use-cases/public-identifiers';

const runtime = process.env.MFA_INTEGRATION_RUNTIME_URL;
const operator = process.env.MFA_INTEGRATION_OPERATOR_URL;
function client(url: string | undefined, role: string) {
  if (!url) throw new Error('Missing test fixture');
  const parsed = new URL(url);
  if (
    parsed.hostname !== '127.0.0.1' ||
    !parsed.port ||
    ['15432', '25432'].includes(parsed.port) ||
    parsed.protocol !== 'postgresql:' ||
    !!parsed.search ||
    !!parsed.hash ||
    parsed.pathname !== '/identity_mfa_test' ||
    parsed.username !== role
  )
    throw new Error('Expected disposable PostgreSQL');
  return new Client({ connectionString: url });
}
const suite = runtime && operator ? describe : describe.skip;
suite('Public identifiers on disposable PostgreSQL', () => {
  let owner: Client;
  let reader: Client;
  let directory: DrizzleIdentifierDirectory;
  let resolver: PublicIdentifiers;
  beforeAll(async () => {
    owner = client(operator, 'identity_user');
    reader = client(runtime, 'identity_runtime');
    await owner.connect();
    await reader.connect();
    directory = new DrizzleIdentifierDirectory(drizzle(reader, { schema }));
    resolver = new PublicIdentifiers(directory);
    await owner.query(
      "INSERT INTO estates(code) VALUES ('EST-North'),('EST-South')",
    );
    await owner.query(
      "INSERT INTO divisions(estate_id,code) SELECT id,'DIV-7' FROM estates WHERE code IN ('EST-North','EST-South')",
    );
    await owner.query(
      "INSERT INTO divisions(estate_id,code) SELECT id,'DIV-8' FROM estates WHERE code='EST-North'",
    );
  });
  afterAll(async () => {
    await reader?.end();
    await owner?.end();
  });
  it('resolves preserved pre-upgrade identities without implying activation', async () => {
    const [existing] = await directory.usersBy('USR-001');
    expect(await resolver.userId('USR-001')).toBe(existing.id);
    expect(subjectV2(existing)).toEqual({ subject: 'USR-001' });
    await expect(resolver.userId('USR-missing')).rejects.toThrow(
      UnresolvedIdentifier,
    );
  });
  it('qualifies duplicate division codes by estate and forbids cross pairs', async () => {
    const north = await resolver.scope('EST-North', 'DIV-7');
    const south = await resolver.scope('EST-South', 'DIV-7');
    expect(north.estateId).toBe(await resolver.estateId('EST-North'));
    expect(north.divisionId).not.toBe(south.divisionId);
    expect(pairV2((await directory.pairsBy('EST-North', 'DIV-7'))[0])).toEqual({
      estateId: 'EST-North',
      divisionId: 'DIV-7',
    });
    await expect(resolver.scope('EST-South', 'DIV-8')).rejects.toThrow(
      UnresolvedIdentifier,
    );
    await expect(resolver.estateId('EST-Unknown')).rejects.toThrow(
      UnresolvedIdentifier,
    );
  });
  it('pages literal catalog results under the exact parent without expanding membership', async () => {
    const estateId = await resolver.estateId('EST-North');
    const subject = await resolver.userId('USR-001');
    await drizzle(reader, { schema }).transaction(
      async (tx) => {
        const directory = new OrganizationDirectory(tx);
        const filter = {
          kind: 'divisions' as const,
          estateId,
          page: 1,
          pageSize: 1,
        };
        const page = await directory.catalog(filter);
        expect(page.total).toBe(2);
        expect(page.items.map((i) => i.code)).toEqual(['DIV-7']);
        expect(
          (await directory.catalog({ ...filter, page: 2 })).items[0].code,
        ).toBe('DIV-8');
        expect(
          (await directory.catalog({ ...filter, search: '%' })).total,
        ).toBe(0);
        expect(
          (
            await directory.catalog({
              kind: 'estates',
              search: 'north',
              page: 1,
              pageSize: 2,
            })
          ).items,
        ).toEqual([{ id: estateId, code: 'EST-North' }]);
        await expect(directory.catalog({ ...filter, page: 0 })).rejects.toThrow(
          RangeError,
        );
        expect(await directory.current(subject)).toEqual([]);
        expect(await directory.history(subject, filter)).toEqual([]);
      },
      { isolationLevel: 'repeatable read', accessMode: 'read only' },
    );
  });

  it('distinguishes former assignments and rejects ambiguous active pairs', async () => {
    const pair = await resolver.scope('EST-North', 'DIV-7');
    const userId = await resolver.userId('USR-001');
    const marker = new Error('rollback synthetic rows');
    await expect(
      drizzle(owner, { schema }).transaction(async (tx) => {
        await tx
          .select()
          .from(schema.users)
          .where(eq(schema.users.id, userId))
          .for('update');
        await tx.insert(schema.assignments).values([
          { ...pair, userId, revokedAt: new Date(Date.now() + 1000) },
          { ...pair, userId },
        ]);
        const directory = new OrganizationDirectory(tx);
        expect(await directory.current(userId)).toHaveLength(1);
        const history = await directory.history(userId, {
          page: 1,
          pageSize: 5,
        });
        expect(history).toHaveLength(2);
        expect(history.filter((row) => row.revokedAt)).toHaveLength(1);
        await expect(
          tx.insert(schema.assignments).values({ ...pair, userId }),
        ).rejects.toMatchObject({ cause: { code: '23505' } });
        throw marker;
      }),
    ).rejects.toBe(marker);
  });

  it('keeps audit reads and trigger execution outside the runtime role', async () => {
    const result = await reader.query(
      "SELECT has_function_privilege(current_user,'public.guard_failed_activation()','EXECUTE') AS execute, has_table_privilege(current_user,'public.management_events','SELECT') AS read",
    );
    expect(result.rows).toEqual([{ execute: false, read: false }]);
  });

  it('prevents duplicate bindings within the approved uniqueness domain', async () => {
    for (const sql of [
      "INSERT INTO estates(code) VALUES ('EST-North')",
      "INSERT INTO divisions(estate_id,code) SELECT id,'DIV-7' FROM estates WHERE code='EST-North'",
      "INSERT INTO users(company_user_id,full_name,password_hash,role) VALUES ('USR-001','Synthetic','placeholder','FIELD_WORKER')",
    ]) {
      await expect(owner.query(sql)).rejects.toMatchObject({ code: '23505' });
    }
  });

  it('denies identifier writes to the Phase 10B runtime role', async () => {
    for (const sql of [
      "UPDATE users SET company_user_id='USR-99' WHERE company_user_id='USR-001'",
      "UPDATE estates SET code='EST-X' WHERE code='EST-North'",
      "UPDATE divisions SET code='DIV-Y' WHERE code='DIV-8'",
      "UPDATE divisions SET estate_id=(SELECT id FROM estates WHERE code='EST-South') WHERE code='DIV-8'",
      "UPDATE users SET id=gen_random_uuid() WHERE company_user_id='USR-001'",
      "DELETE FROM estates WHERE code='EST-North'",
      "DELETE FROM divisions WHERE code='DIV-8'",
      "DELETE FROM users WHERE company_user_id='USR-001'",
      'TRUNCATE divisions CASCADE',
    ]) {
      await expect(reader.query(sql)).rejects.toMatchObject({ code: '42501' });
    }
    await expect(resolver.scope('EST-North', 'DIV-8')).resolves.toBeDefined();
  });
});
