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
