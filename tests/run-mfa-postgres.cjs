require('../scripts/check-migrations.cjs');
const { spawnSync } = require('node:child_process');
const { createHash, randomBytes } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { Client } = require('pg');
const { drizzle } = require('drizzle-orm/node-postgres');
const { migrate } = require('drizzle-orm/node-postgres/migrator');

const password = () => randomBytes(24).toString('base64url');
const name = 'tealeaf-mfa-test-' + randomBytes(5).toString('hex');
const adminPassword = password();
const migrationPassword = password();
const runtimePassword = password();
const operatorPassword = password();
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

async function expectRejected(operation, message) {
  let rejected = false;
  try {
    await operation;
  } catch {
    rejected = true;
  }
  if (!rejected) throw new Error(message);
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
      const bootstrapRoles = readFileSync(
        'scripts/provision-identity-bootstrap-role.sql',
        'utf8',
      )
        .replace(/^\\set[^\r\n]*/m, '')
        .replaceAll('identity_db', 'identity_mfa_test');
      await admin.query(bootstrapRoles);
      await admin.query(`
        CREATE ROLE identity_test_operator LOGIN INHERIT
          NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS
          PASSWORD '${operatorPassword}';
        GRANT identity_bootstrap TO identity_test_operator;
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
          "INSERT INTO users(company_user_id,full_name,role,password_hash,is_active) VALUES ('USR-001','Synthetic baseline','SUPERVISOR','synthetic-placeholder',false) RETURNING id",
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
        await database.dialect.migrate(migrations.slice(0, 11), database.session, options);
        const baseline = await migrator.query('SELECT count(*)::int AS count FROM drizzle.__drizzle_migrations');
        if (baseline.rows[0].count !== 11) throw new Error('Unexpected baseline');
        await migrator.query('BEGIN');
        await migrator.query(migrations[11].sql.join('\n'));
        await migrator.query('ROLLBACK');
        const rolledBack = await migrator.query("SELECT to_regprocedure('public.guard_failed_activation()') IS NULL AS absent");
        if (!rolledBack.rows[0].absent) throw new Error('Migration rollback failed');
        await database.dialect.migrate(migrations.slice(0, 12), database.session, options);
        await migrator.query('BEGIN');
        for(const file of migrations.slice(12)) await migrator.query(file.sql.join('\n'));
        await migrator.query('ROLLBACK');
        if(!(await migrator.query("SELECT to_regclass('public.identity_personal') IS NULL AS absent")).rows[0].absent) throw new Error('Candidate rollback failed');
        await migrate(database, options);
        await migrate(database, options);
        // Match Phase 10B's column-level runtime privileges after 0006.
        await migrator.query(
          readFileSync(
            'scripts/phase10a-proposed-permissions.sql',
            'utf8',
          ).trimStart(),
        );
        const operatorFunctions = readFileSync(
          'scripts/provision-identity-operator-functions.sql',
          'utf8',
        )
          .replace(/^\\set[^\r\n]*/m, '')
          .replaceAll('identity_db', 'identity_mfa_test');
        await migrator.query(operatorFunctions);
        const preserved = await migrator.query(
          "SELECT 1 FROM users u JOIN user_mfa_totp f ON f.user_id=u.id WHERE u.id=$1 AND u.company_user_id='USR-001' AND NOT u.is_active AND u.inactive_reason IS NULL AND u.password_hash='synthetic-placeholder' AND f.version=3 AND f.encrypted_secret='synthetic-ciphertext'",
          [before],
        );
        if (preserved.rowCount !== 1)
          throw new Error('Existing fixture not preserved');
        const journal = await migrator.query(
          'SELECT count(*)::int AS count FROM drizzle.__drizzle_migrations',
        );
        if (journal.rows[0].count !== migrations.length)
          throw new Error('Unexpected migration journal count');
        console.log(
          'Isolated PostgreSQL: upgraded eleven migrations to candidate, MFA permissions, and restricted operator functions',
        );
      } finally {
        await migrator.end();
      }
      const operatorClient = await connect(
        url('identity_test_operator', operatorPassword),
      );
      try {
        const sequence = await operatorClient.query(
          'SELECT identity_operator.reserve_first_admin_number()::text AS n',
        );
        const companyUserId =
          'USR-' + sequence.rows[0].n.toString().padStart(3, '0');
        const activationDigest = createHash('sha256')
          .update(randomBytes(32).toString('base64url'))
          .digest('hex');
        const created = await operatorClient.query(
          `SELECT * FROM identity_operator.create_first_admin(
            $1, $2, $3, $4, $5, clock_timestamp() + interval '1 hour'
          )`,
          [
            companyUserId,
            'Synthetic First Administrator',
            'admin@example.invalid',
            '$argon2id$v=19$m=65536,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
            activationDigest,
          ],
        );
        const userId = created.rows[0].user_id;
        const firstInvitation = await admin.query(
          `SELECT p.version = u.authorization_version AS valid
           FROM public.users u JOIN public.password_proofs p ON p.user_id = u.id
           WHERE u.id = $1 AND p.purpose = 'activation' AND p.consumed_at IS NULL`,
          [userId],
        );
        if (firstInvitation.rowCount !== 1 || !firstInvitation.rows[0].valid)
          throw new Error(
            'Initial activation must match the post-permission account version',
          );

        await expectRejected(
          operatorClient.query(
            'SELECT identity_operator.reserve_first_admin_number()',
          ),
          'Repeated first-Administrator bootstrap was not rejected',
        );
        const replacementActivationDigest = createHash('sha256')
          .update(randomBytes(32).toString('base64url'))
          .digest('hex');
        const invitation = await operatorClient.query(
          `SELECT * FROM identity_operator.issue_admin_activation(
            $1, $2, $3, clock_timestamp() + interval '1 hour'
          )`,
          [userId, 'admin@example.invalid', replacementActivationDigest],
        );
        if (
          invitation.rows[0].company_user_id !== companyUserId ||
          invitation.rows[0].email !== 'admin@example.invalid'
        ) {
          throw new Error('Pending Administrator activation was not reissued');
        }
        await expectRejected(
          operatorClient.query(
            `SELECT * FROM identity_operator.issue_admin_activation(
              $1, $2, $3, clock_timestamp() + interval '1 hour'
            )`,
            [
              userId,
              'wrong@example.invalid',
              createHash('sha256').update('wrong-email').digest('hex'),
            ],
          ),
          'Wrong-account Administrator activation was not rejected',
        );
        const activation = await admin.query(
          'SELECT consumed_at FROM public.password_proofs WHERE digest=$1',
          [replacementActivationDigest],
        );
        if (activation.rowCount !== 1 || activation.rows[0].consumed_at)
          throw new Error(
            'Activation proof was not stored as unconsumed digest',
          );
        const revokedActivation = await operatorClient.query(
          'SELECT identity_operator.revoke_admin_activation($1,$2,$3) AS revoked',
          [userId, 'admin@example.invalid', replacementActivationDigest],
        );
        if (!revokedActivation.rows[0].revoked)
          throw new Error('Administrator activation proof revocation failed');
        await admin.query(
          'UPDATE public.users SET is_active=true,inactive_reason=NULL WHERE id=$1',
          [userId],
        );
        const grantDigest = createHash('sha256')
          .update(randomBytes(32).toString('base64url'))
          .digest('hex');
        const grant = await operatorClient.query(
          `SELECT * FROM identity_operator.issue_admin_mfa_grant(
            $1, $2, 'initial', $3
          )`,
          [userId, 'admin@example.invalid', grantDigest],
        );
        await expectRejected(
          operatorClient.query(
            `SELECT * FROM identity_operator.issue_admin_mfa_grant(
              $1, $2, 'initial', $3
            )`,
            [
              userId,
              'other@example.invalid',
              createHash('sha256').update('wrong').digest('hex'),
            ],
          ),
          'Wrong-account enrollment grant issuance was not rejected',
        );
        const expirySeconds =
          (new Date(grant.rows[0].expires_at).getTime() - Date.now()) / 1000;
        if (expirySeconds < 290 || expirySeconds > 300)
          throw new Error('Administrator enrollment grant lifetime changed');
        const canReadUsers = await operatorClient
          .query('SELECT id FROM public.users LIMIT 1')
          .then(() => true)
          .catch(() => false);
        if (canReadUsers)
          throw new Error('Operator role can read user records directly');
        const canRuntimeIssue = await admin.query(
          "SELECT has_function_privilege('identity_runtime', 'identity_operator.issue_admin_mfa_grant(uuid,character varying,text,text)', 'EXECUTE') AS allowed",
        );
        if (canRuntimeIssue.rows[0].allowed)
          throw new Error('Runtime role can issue Administrator grants');
        const runtimeClient = await connect(
          url('identity_runtime', runtimePassword),
        );
        try {
          await expectRejected(
            runtimeClient.query(
              'SELECT * FROM identity_operator.issue_admin_mfa_grant($1,$2,$3,$4)',
              [
                userId,
                'admin@example.invalid',
                'initial',
                createHash('sha256').update('unauthorized').digest('hex'),
              ],
            ),
            'Runtime role executed the operator-only grant function',
          );
          const peer = await connect(
            url('identity_test_operator', operatorPassword),
          );
          try {
            await require('./management-provisioning.cjs')(admin, operatorClient, peer, runtimeClient, () => connect(url('identity_runtime', runtimePassword)));
            for (const kind of ['generic', 'approved', 'password', 'failed']) {
              const email = kind + '@example.invalid';
              const id = randomBytes(16).toString('hex');
              const args = [id, kind, email];
              await admin.query('BEGIN');
              await admin.query(
                `INSERT INTO users(id,company_user_id,email,full_name,password_hash,role,is_active,inactive_reason)
                VALUES($1,$2,$3,'Test','placeholder','ADMINISTRATOR',false,'pending')`,
                args,
              );
              await admin.query(
                "INSERT INTO management_events(user_id,actor_id,event) VALUES($1,$2,'create')",
                [id, userId],
              );
              await admin.query(
                "INSERT INTO password_proofs(user_id,purpose,digest,version,expires_at) VALUES($1,'activation',$2,1,now()+interval '1 hour')",
                [id, randomBytes(32).toString('hex')],
              );
              await admin.query('COMMIT');
              await admin.query('BEGIN');
              await admin.query(
                'UPDATE password_proofs SET consumed_at=clock_timestamp() WHERE user_id=$1',
                [id],
              );
              await admin.query(
                'INSERT INTO management_events(user_id,actor_id,event) VALUES($1,$2,$3)',
                [
                  id,
                  userId,
                  ['generic', 'approved'].includes(kind)
                    ? 'deactivated'
                    : 'activation_delivery_failed',
                ],
              );
              await admin.query(
                "UPDATE users SET inactive_reason='deactivated',authorization_version=2,updated_at=clock_timestamp() WHERE id=$1",
                [id],
              );
              await admin.query('COMMIT');
              if (kind === 'password')
                await admin.query(
                  "INSERT INTO security_events(user_id,event) VALUES($1,'password_changed')",
                  [id],
                );
              if (kind === 'approved')
                await admin.query(
                  "INSERT INTO identity_operator_audit(id,target_user_id,action,operator_login,evidence) SELECT id,user_id,'historical_exception_approved',session_user,'fixture' FROM management_events WHERE user_id=$1 AND event='deactivated'",
                  [id],
                );
              const sql = 'SELECT public.recover_failed_activation($1,$2,$3)';
              await expectRejected(
                runtimeClient.query(sql, args),
                'runtime recovery',
              );
              await expectRejected(
                operatorClient.query(sql, [id, kind, 'wrong@example.invalid']),
                'email mismatch',
              );
              if (['generic', 'password'].includes(kind)) {
                await expectRejected(
                  operatorClient.query(sql, args),
                  'unsafe recovery',
                );
                continue;
              }
              const results = await Promise.allSettled([
                operatorClient.query(sql, args),
                peer.query(sql, args),
              ]);
              if (results.filter((r) => r.status === 'fulfilled').length !== 1)
                throw Error('race');
              await expectRejected(
                operatorClient.query(sql, args),
                'repeat recovery',
              );
              const result = await admin.query(
                `SELECT 1 FROM users u JOIN management_events m ON u.id=m.user_id
                JOIN identity_operator_audit a ON a.id=m.operator_audit_id AND a.target_user_id=u.id
                WHERE u.id=$1 AND NOT u.is_active AND u.inactive_reason='pending' AND u.authorization_version=3
                AND m.event='activation_recovered' AND a.action=m.event`,
                [id],
              );
              if (result.rowCount !== 1) throw Error('audit');
            }
            console.log(
              'Isolated recovery eligibility, privilege, race, replay and audit checks passed',
            );
          } finally {
            await peer.end();
          }
        } finally {
          await runtimeClient.end();
        }
        const audit = await admin.query(
          'SELECT action FROM public.identity_operator_audit WHERE target_user_id=$1 ORDER BY created_at,id',
          [userId],
        );
        if (
          audit.rows.map((row) => row.action).join(',') !==
          'administrator_bootstrapped,administrator_activation_reissued,administrator_activation_revoked,mfa_enrollment_grant_issued'
        ) {
          throw new Error('Operator audit trail is incomplete');
        }
        console.log(
          'Isolated PostgreSQL: bootstrap and MFA grant operations passed least-privilege checks',
        );
      } finally {
        await operatorClient.end();
      }
      stage = 'rehearsing fresh install, rollback and verified restore';
      await require('./rehearse-restore.cjs')({
        admin, docker, name,
        connectAs: (db) => connect(url('identity_migrator', migrationPassword).replace('/identity_mfa_test', '/' + db)),
      });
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
  } catch (err) {
    console.error(
      'failed SQL',
      err.cause?.code ?? err.code,
      err.cause?.position ?? err.position,
      err.cause?.routine ?? err.routine,
    );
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
