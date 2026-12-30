// Runs only inside the disposable PostgreSQL harness. No host dump or secret output.
const assert = require('node:assert/strict');
const { drizzle } = require('drizzle-orm/node-postgres');
const { migrate } = require('drizzle-orm/node-postgres/migrator');
const { readFileSync } = require('node:fs');

module.exports = async ({ admin, docker, name, connectAs }) => {
  assert.match(name, /^tealeaf-mfa-test-[a-f0-9]{10}$/);
  const source = 'identity_mfa_test';
  assert.equal(
    (await admin.query('select current_database() db')).rows[0].db,
    source,
  );
  const run = (...args) => {
    const result = docker(['exec', name, ...args]);
    if (result.status !== 0)
      throw new Error(args[0] + ' failed in disposable lab');
    return result.stdout;
  };
  const manifest = JSON.parse(readFileSync('identity.migrations.json', 'utf8'));
  const check = async (client) => {
    const { rows } = await client.query(
      'SELECT hash,created_at FROM drizzle.__drizzle_migrations ORDER BY created_at',
    );
    assert.deepEqual(
      rows,
      manifest.map((m) => ({ hash: m.sha256, created_at: String(m.when) })),
    );
  };
  await admin.query('CREATE DATABASE identity_fresh OWNER identity_migrator');
  const fresh = await connectAs('identity_fresh');
  try {
    await fresh.query(
      'ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO identity_runtime',
    );
    await migrate(drizzle(fresh), { migrationsFolder: 'drizzle' });
    await check(fresh);
    console.log('Verified fresh database');
    await fresh.query('BEGIN');
    await fresh.query(
      "INSERT INTO public.estates(code) VALUES ('EST-rollback')",
    );
    await fresh.query('ROLLBACK');
    assert.equal(
      (await fresh.query('SELECT 1 FROM public.estates')).rowCount,
      0,
    );
  } finally {
    await fresh.end();
  }

  const file = '/tmp/synthetic.dump';
  run('pg_dump', '-U', 'identity_user', '-Fc', '-f', file, source);
  run('pg_restore', '--list', file);
  await admin.query('CREATE DATABASE identity_restore OWNER identity_user');
  run(
    'pg_restore',
    '-U',
    'identity_user',
    '-d',
    'identity_restore',
    '--exit-on-error',
    '--single-transaction',
    file,
  );
  const query = (db, sql) =>
    run(
      'psql',
      '-XAt',
      '-U',
      'identity_user',
      '-d',
      db,
      '-v',
      'ON_ERROR_STOP=1',
      '-c',
      sql,
    );
  const catalog =
    "SELECT format('%I.%I',schemaname,tablename) FROM pg_tables WHERE schemaname IN ('public','drizzle','identity_operator') ORDER BY 1";
  const tables = query(source, catalog).trim().split(/\s+/);
  assert(tables.includes('public.users'));
  const checks = tables.map(
    (table) =>
      "SELECT '" +
      table +
      "',count(*),encode(sha256(convert_to(jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text)::text,'UTF8')),'hex') FROM " +
      table +
      ' t',
  );
  for (const seq of ['company_user_numbers', 'estate_numbers', 'division_numbers'])
    checks.push(
      "SELECT '" + seq + "',last_value,is_called::text FROM public." + seq,
    );
  const snapshot = checks.join(' UNION ALL ') + ' ORDER BY 1';
  const expected = query(source, snapshot);
  await admin.query(
    'GRANT CREATE ON DATABASE identity_restore TO identity_migrator',
  );
  const restored = await connectAs('identity_restore');
  try {
    await check(restored);
    console.log('Verified restore journal');
    await migrate(drizzle(restored), { migrationsFolder: 'drizzle' });
    await check(restored);
    assert.equal(query('identity_restore', catalog), query(source, catalog));
    assert.equal(query('identity_restore', snapshot), expected);
    const acl =
      "SELECT n.nspname,p.proname,p.proowner,p.proacl,p.proconfig FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE p.prosecdef AND n.nspname IN ('public','identity_operator') ORDER BY 1,2";
    assert.equal(query('identity_restore', acl), query(source, acl));
  } finally {
    await restored.end();
    await admin.query(
      'REVOKE CREATE ON DATABASE identity_restore FROM identity_migrator',
    );
  }
  console.log(
    'Verified fresh install, transaction rollback, archive restore and baseline replay',
  );
};
