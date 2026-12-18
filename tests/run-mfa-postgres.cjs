require('../scripts/check-migrations.cjs');
const { spawnSync } = require('node:child_process');
const { randomBytes } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { Client } = require('pg');
const { drizzle } = require('drizzle-orm/node-postgres');
const { migrate } = require('drizzle-orm/node-postgres/migrator');

const password = () => randomBytes(24).toString('base64url');
const name = 'tealeaf-mfa-test-' + randomBytes(5).toString('hex');
const adminPassword = password();
const migrationPassword = password();
const runtimePassword = password();
const docker = (args, env = process.env) =>
  spawnSync('docker', args, { encoding: 'utf8', env });

async function connect(connectionString) {
  for (let index = 0; index < 60; index++) {
    const client = new Client({
      connectionString,
      connectionTimeoutMillis: 800,
    });
    try {
      await client.connect();
      return client;
    } catch {
      await client.end().catch(() => undefined);
      await new Promise((resolve) => setTimeout(resolve, 200));
    }
  }
  throw new Error('Isolated PostgreSQL did not become ready');
}

async function run() {
  let started = false;
  let stage = 'starting the isolated container';
  try {
    const created = docker(
      [
        'run',
        '--rm',
        '--pull',
        'never',
        '-d',
        '--name',
        name,
        '-p',
        '127.0.0.1::5432',
        '-e',
        'POSTGRES_PASSWORD',
        '-e',
        'POSTGRES_USER=identity_user',
        '-e',
        'POSTGRES_DB=identity_mfa_test',
        'postgres:17',
      ],
      { ...process.env, POSTGRES_PASSWORD: adminPassword },
    );
    if (created.status !== 0)
      throw new Error('Docker could not start the isolated container');
    started = true;
    const port = /127\.0\.0\.1:(\d+)/.exec(
      docker(['port', name, '5432/tcp']).stdout ?? '',
    )?.[1];
    if (!port || ['15432', '25432'].includes(port))
      throw new Error('Unexpected isolated port');
    const url = (role, value) =>
      `postgresql://${role}:${value}@127.0.0.1:${port}/identity_mfa_test`;

    stage = 'configuring isolated roles and migrations';
    const admin = await connect(url('identity_user', adminPassword));
    try {
      await admin.query(`
        CREATE ROLE identity_runtime LOGIN PASSWORD '${runtimePassword}';
        CREATE ROLE identity_migrator LOGIN PASSWORD '${migrationPassword}';
        REVOKE CONNECT, TEMPORARY ON DATABASE identity_mfa_test FROM PUBLIC;
        GRANT CONNECT ON DATABASE identity_mfa_test TO identity_runtime;
        GRANT CONNECT, CREATE ON DATABASE identity_mfa_test TO identity_migrator;
        GRANT USAGE ON SCHEMA public TO identity_runtime;
        GRANT USAGE, CREATE ON SCHEMA public TO identity_migrator;
        ALTER DEFAULT PRIVILEGES FOR ROLE identity_migrator IN SCHEMA public GRANT SELECT ON TABLES TO identity_runtime;
        CREATE SCHEMA drizzle AUTHORIZATION identity_migrator;
        REVOKE ALL ON SCHEMA drizzle FROM PUBLIC, identity_runtime;
      `);
      const migrator = await connect(
        url('identity_migrator', migrationPassword),
      );
      try {
        const database = drizzle(migrator);
        const options = { migrationsFolder: 'drizzle' };
        const migrations = require('drizzle-orm/migrator').readMigrationFiles(
          options,
        );
        await database.dialect.migrate(
          migrations.slice(0, 2),
          database.session,
          options,
        );
        const fixture = await migrator.query(
          "INSERT INTO users(company_user_id,full_name,role,password_hash,is_active) VALUES ('USR-001','Synthetic baseline','ADMINISTRATOR','synthetic-placeholder',false) RETURNING id",
        );
        const before = fixture.rows[0].id;
        await migrator.query(
          "INSERT INTO user_mfa_totp(user_id,version,encrypted_secret) VALUES ($1,3,'synthetic-ciphertext')",
          [before],
        );
        await migrator.query(
          'GRANT INSERT, UPDATE ON public.users TO identity_runtime',
        );
        const permissions = readFileSync(
          'scripts/provision-mfa-permissions.sql',
          'utf8',
        );
        await migrator.query(permissions.replace(/^\\set[^\r\n]*/m, ''));
        await migrate(database, options);
        await migrate(database, options);
        // Match Phase 10B's column-level runtime privileges after 0006.
        await migrator.query(
          readFileSync(
            'scripts/phase10a-proposed-permissions.sql',
            'utf8',
          ).trimStart(),
        );
        const preserved = await migrator.query(
          "SELECT 1 FROM users u JOIN user_mfa_totp f ON f.user_id=u.id WHERE u.id=$1 AND u.company_user_id='USR-001' AND NOT u.is_active AND u.inactive_reason IS NULL AND u.password_hash='synthetic-placeholder' AND f.version=3 AND f.encrypted_secret='synthetic-ciphertext'",
          [before],
        );
        if (preserved.rowCount !== 1)
          throw new Error('Existing fixture not preserved');
        const journal = await migrator.query(
          'SELECT count(*)::int AS count FROM drizzle.__drizzle_migrations',
        );
        if (journal.rows[0].count !== 7)
          throw new Error('Unexpected migration journal count');
        console.log(
          'Isolated PostgreSQL: applied seven Drizzle migrations and the MFA permission script',
        );
      } finally {
        await migrator.end();
      }
      await admin.query(
        'REVOKE CREATE ON DATABASE identity_mfa_test FROM identity_migrator',
      );
    } finally {
      await admin.end();
    }

    stage = 'running isolated PostgreSQL tests';
    const tests = spawnSync(
      process.execPath,
      [
        '--experimental-vm-modules',
        './node_modules/jest/bin/jest.js',
        '--config',
        './tests/jest-e2e.json',
        '--runInBand',
        '--testTimeout=30000',
        'mfa-postgres.e2e-spec.ts',
        'identifiers-postgres.e2e-spec.ts',
        'common-postgres.e2e-spec.ts',
        'mtls-postgres.e2e-spec.ts',
      ],
      {
        stdio: 'inherit',
        env: {
          ...process.env,
          TEST_BASELINE_ONLY: 'yes',
          MFA_INTEGRATION_RUNTIME_URL: url('identity_runtime', runtimePassword),
          MFA_INTEGRATION_OPERATOR_URL: url('identity_user', adminPassword),
        },
      },
    );
    process.exitCode = tests.status ?? 1;
  } catch {
    console.error(`MFA integration failed while ${stage}.`);
    process.exitCode = 1;
  } finally {
    if (started && docker(['stop', name]).status !== 0) {
      console.error('Could not stop the disposable MFA test container.');
      process.exitCode = 1;
    }
  }
}

void run();
