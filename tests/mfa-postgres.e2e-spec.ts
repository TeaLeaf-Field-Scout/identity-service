import { drizzle } from 'drizzle-orm/node-postgres';
import { ConfigService } from '@nestjs/config';
import * as schema from '../src/infrastructure/database/schema';
import { DrizzleLoginProtection } from '../src/infrastructure/repositories/drizzle-login-protection';
import { IdentityDeliveryError } from '../src/application/ports/delivery.port';
import { DELIVERY } from '../src/application/ports/password-store.port';
import { randomUUID, createHash, randomBytes } from 'node:crypto';
import type { INestApplication } from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import { Test } from '@nestjs/testing';
import { generate } from 'otplib';
import { Client } from 'pg';
import request from 'supertest';
import type { App } from 'supertest/types';
import { AppModule } from '../src/app.module';
import { Argon2PasswordService } from '../src/infrastructure/security/argon2-password.service';

const runtime = process.env.MFA_INTEGRATION_RUNTIME_URL;
const operator = process.env.MFA_INTEGRATION_OPERATOR_URL;
const testSuite = runtime && operator ? describe : describe.skip;
const base = '/api/v1/auth';
const id = 'cb07ec69-0575-4549-9b2e-6d7608b32d25';
const credentials = {
  companyUserId: 'TEST-ADMIN',
  password: 'isolated-fixture-password',
};

function isolatedUrl(value: string | undefined, role: string) {
  if (!value) throw new Error('Missing isolated test URL');
  const url = new URL(value);
  if (
    !['localhost', '127.0.0.1'].includes(url.hostname) ||
    url.pathname !== '/identity_mfa_test' ||
    url.username !== role ||
    !url.port ||
    ['15432', '25432'].includes(url.port) ||
    url.protocol !== 'postgresql:' ||
    !!url.search ||
    !!url.hash
  )
    throw new Error('Unexpected isolated test database');
  return value;
}

testSuite('Administrator MFA with isolated PostgreSQL', () => {
  const invitations = new Map<string, string>();
  let supervisorId: string;
  let otp = '';
  const serviceKey = randomBytes(32).toString('base64url');
  let app: INestApplication<App>;
  let db: Client;
  const http = () => request(app.getHttpServer());
  let challengeTime = 0;
  let accessToken = '';
  let setupKey = '';
  let recoveryCode = '';

  const approvedRecipients = new Set(
    [
      'provisioning',
      'validation',
      'supervisor',
      'disease_expert',
      'reporting_user',
      'field_worker',
      'expired-invitation',
      'rollback',
      'temporary',
      'permanent',
      'uncertain',
      'synthetic-one',
      'synthetic-two',
      'synthetic.admin',
    ].map((name) => name + '@example.invalid'),
  );

  async function startApp() {
    const module = await Test.createTestingModule({
      imports: [AppModule],
    })
      .overrideProvider(DELIVERY)
      .useValue({
        acceptsRecipient: (email: string) => approvedRecipients.has(email),
        sendActivation: async (user: string, email: string, token: string) => {
          if (!approvedRecipients.has(email))
            throw new IdentityDeliveryError('policy');
          for (const reason of ['temporary', 'permanent', 'uncertain'] as const)
            if (email === reason + '@example.invalid')
              throw new IdentityDeliveryError(reason);
          invitations.set(user, token);
        },
        sendRecoveryCode: async (
          _user: string,
          _email: string,
          code: string,
        ) => {
          otp = code;
        },
        sendMfaEnrollmentGrant: async () => {},
      })
      .compile();
    app = module.createNestApplication();
    // Exercise a real HTTP listener confined to the disposable database suite.
    await app.listen(0, '127.0.0.1');
  }

  beforeAll(async () => {
    process.env.REVIEW_SERVICE_KEY = serviceKey;
    process.env.DATABASE_URL = isolatedUrl(runtime, 'identity_runtime');
    process.env.LOGIN_RATE_LIMIT = '100';
    process.env.MFA_TOTP_ISSUER = 'Isolated MFA';
    process.env.MFA_ENCRYPTION_ACTIVE_KEY_ID = 'test';
    process.env.MFA_ENCRYPTION_KEYS = `test=${randomBytes(32).toString('base64url')}`;
    process.env.MFA_PROOF_DIGEST_KEY = randomBytes(32).toString('base64url');
    db = new Client({
      connectionString: isolatedUrl(operator, 'identity_user'),
    });
    await db.connect();
    const hash = await new Argon2PasswordService().hash(credentials.password);
    await db.query(
      "INSERT INTO users (id, company_user_id, full_name, password_hash, role) VALUES ($1,$2,'Test Administrator',$3,'ADMINISTRATOR')",
      [id, credentials.companyUserId, hash],
    );
    await db.query(
      "INSERT INTO account_permissions(user_id,permission) VALUES ($1,'identity.users.manage')",
      [id],
    );
    await startApp();
  }, 15_000);

  afterAll(async () => {
    if (app) await app.close();
    if (db) await db.end();
  });

  it('blocks password-only tokens and enrolls only with an independently issued grant', async () => {
    await http()
      .post(base + '/login')
      .send(credentials)
      .expect(403)
      .expect('Cache-Control', 'no-store');
    const expiredGrant = randomBytes(32).toString('base64url');
    await db.query(
      "INSERT INTO mfa_enrollment_grants (digest,user_id,purpose,issued_at,expires_at) VALUES ($1,$2,'initial',now()-interval '2 minutes',now()-interval '1 minute')",
      [createHash('sha256').update(expiredGrant).digest('hex'), id],
    );
    await http()
      .post(base + '/login')
      .send({ ...credentials, enrollmentAuthorization: expiredGrant })
      .expect(403);
    const otherAdmin = randomUUID();
    const otherGrant = randomBytes(32).toString('base64url');
    await db.query(
      "INSERT INTO users (id,company_user_id,full_name,password_hash,role) VALUES ($1,$2,'Other synthetic admin','synthetic-placeholder','ADMINISTRATOR')",
      [otherAdmin, `TEST-${otherAdmin}`],
    );
    await db.query(
      "INSERT INTO mfa_enrollment_grants (digest,user_id,purpose,expires_at) VALUES ($1,$2,'initial',now()+interval '1 minute')",
      [createHash('sha256').update(otherGrant).digest('hex'), otherAdmin],
    );
    await http()
      .post(base + '/login')
      .send({ ...credentials, enrollmentAuthorization: otherGrant })
      .expect(403);
    const wrongPurposeGrant = randomBytes(32).toString('base64url');
    await db.query(
      "INSERT INTO mfa_enrollment_grants (digest,user_id,purpose,expires_at) VALUES ($1,$2,'reset',now()+interval '1 minute')",
      [createHash('sha256').update(wrongPurposeGrant).digest('hex'), id],
    );
    await http()
      .post(base + '/login')
      .send({ ...credentials, enrollmentAuthorization: wrongPurposeGrant })
      .expect(403);
    const old = new JwtService().sign(
      {},
      {
        subject: id,
        issuer: process.env.JWT_ISSUER,
        audience: process.env.JWT_AUDIENCE,
        secret: Buffer.from(process.env.JWT_SECRET ?? '', 'base64url'),
        expiresIn: 60,
      },
    );
    await http()
      .get(base + '/me')
      .set('Authorization', `Bearer ${old}`)
      .expect(401);
    const grant = randomBytes(32).toString('base64url');
    await db.query(
      "INSERT INTO mfa_enrollment_grants (digest,user_id,purpose,expires_at) VALUES ($1,$2,'initial',now()+interval '1 minute')",
      [createHash('sha256').update(grant).digest('hex'), id],
    );
    const login = await http()
      .post(base + '/login')
      .send({ ...credentials, enrollmentAuthorization: grant })
      .expect(200);
    const pending = login.body as {
      status: string;
      enrollment: { enrollmentId: string };
      accessToken?: string;
    };
    expect(pending.status).toBe('mfa_enrollment_required');
    expect(pending.accessToken === undefined).toBe(true);
    await http()
      .post(base + '/login')
      .send({ ...credentials, enrollmentAuthorization: grant })
      .expect(403);
    const { enrollmentId } = pending.enrollment;
    const setup = await http()
      .post(base + '/mfa/enrollment/start')
      .send({ enrollmentId })
      .expect(200);
    ({ setupKey } = setup.body as { setupKey: string });
    challengeTime = Math.floor(Date.now() / 30_000) * 30;
    const code = await generate({
      secret: setupKey,
      epoch: challengeTime - 30,
    });
    const confirm = await http()
      .post(base + '/mfa/enrollment/confirm')
      .send({ enrollmentId, code })
      .expect(200);
    const completed = confirm.body as {
      session: { accessToken: string };
      recoveryCodes: string[];
    };
    accessToken = completed.session.accessToken;
    recoveryCode = completed.recoveryCodes[0];
    expect(completed.recoveryCodes.length).toBe(10);
    await http()
      .post(base + '/mfa/enrollment/confirm')
      .send({ enrollmentId, code })
      .expect(410);
    await http()
      .get(base + '/me')
      .set('Authorization', `Bearer ${accessToken}`)
      .expect(200)
      .expect({
        id,
        companyUserId: credentials.companyUserId,
        fullName: 'Test Administrator',
        role: 'ADMINISTRATOR',
      });
  });

  it('accepts a TOTP only once across concurrent challenges', async () => {
    const challenges = await Promise.all(
      [1, 2].map(async () => {
        const response = await http()
          .post(base + '/login')
          .send(credentials)
          .expect(200);
        return (response.body as { challenge: { challengeId: string } })
          .challenge.challengeId;
      }),
    );
    const code = await generate({ secret: setupKey, epoch: challengeTime });
    const responses = await Promise.all(
      challenges.map((challengeId) =>
        http()
          .post(base + '/mfa/verify')
          .send({ challengeId, code }),
      ),
    );
    expect(
      responses.map((response) => response.status).sort((a, b) => a - b),
    ).toEqual([200, 401]);
  });

  it('limits directory and statistics to authenticated managers and validates query fields', async () => {
    const get = (path: string) =>
      http()
        .get('/api/v1/accounts' + path)
        .set('Authorization', 'Bearer ' + accessToken);
    await http().get('/api/v1/accounts').expect(401);
    await http()
      .get(base + '/profile')
      .expect(401);
    for (const query of [
      'page=0',
      'pageSize=101',
      'sort=passwordHash',
      'role=INVALID',
      'unknown=1',
    ])
      await get('?' + query).expect(400);
    const stats = await get('/statistics').expect(200);
    expect(stats.body).toMatchObject({
      totalUsers: Number(
        (await db.query('SELECT count(*) FROM users')).rows[0].count,
      ),
    });
    const page = await get(
      '?pageSize=1&sort=companyUserId&direction=desc&role=ADMINISTRATOR&status=active',
    ).expect(200);
    const { items } = page.body as {
      items: { id: string; companyUserId: string }[];
    };
    expect(items).toHaveLength(1);
    expect(Object.keys(items[0]).sort()).toEqual([
      'companyUserId',
      'createdAt',
      'email',
      'fullName',
      'id',
      'role',
      'status',
    ]);
    expect((await get('/' + items[0].id).expect(200)).body).toEqual(items[0]);
    expect(
      (await get('?search=' + items[0].companyUserId).expect(200)).body,
    ).toMatchObject({ items: [items[0]] });
    await get('/' + randomUUID()).expect(404);
  });

  it('rejects blocked recipients without allocating a company number', async () => {
    const sequence = 'SELECT last_value, is_called FROM company_user_numbers';
    const before = await db.query(sequence);
    const email = 'blocked@example.invalid';
    await http()
      .post('/api/v1/accounts')
      .set('Authorization', 'Bearer ' + accessToken)
      .send({ fullName: 'Blocked Recipient', email, role: 'ADMINISTRATOR' })
      .expect(400);
    expect((await db.query(sequence)).rows).toEqual(before.rows);
    expect(
      (await db.query('SELECT id FROM users WHERE email=$1', [email])).rowCount,
    ).toBe(0);
  });

  it('normalizes input, rejects a concurrent duplicate, and writes one creation audit event', async () => {
    const create = (email: string) =>
      http()
        .post('/api/v1/accounts')
        .set('Authorization', 'Bearer ' + accessToken)
        .send({
          fullName: '  Synthetic Disease Expert  ',
          email,
          role: 'DISEASE_EXPERT',
        });
    const replies = await Promise.all([
      create(' Provisioning@example.invalid '),
      create('provisioning@EXAMPLE.INVALID'),
    ]);
    expect(replies.map((r) => r.status).sort((a, b) => a - b)).toEqual([
      201, 409,
    ]);
    const success = replies.find((r) => r.status === 201);
    expect(success?.body).toEqual({
      id: expect.any(String),
      companyUserId: expect.stringMatching(/^USR-\d{3,}$/),
      status: 'pending',
    });
    const check = await db.query(
      'SELECT u.full_name, u.email, u.is_active, u.inactive_reason, e.event, e.actor_id, e.created_at FROM users u JOIN management_events e ON e.user_id=u.id WHERE u.email=$1',
      ['provisioning@example.invalid'],
    );
    expect(check.rows).toEqual([
      {
        full_name: 'Synthetic Disease Expert',
        email: 'provisioning@example.invalid',
        is_active: false,
        inactive_reason: 'pending',
        event: 'create',
        actor_id: id,
        created_at: expect.any(Date),
      },
    ]);
    await expect(
      db.query(
        "INSERT INTO users (company_user_id, full_name, role, email, password_hash, is_active) VALUES ('TEST-DUPLICATE', 'Synthetic duplicate', 'SUPERVISOR', $1, 'placeholder', false)",
        [' PROVISIONING@example.invalid '],
      ),
    ).rejects.toMatchObject({
      code: '23505',
      constraint: 'users_normalized_email_unique',
    });
  });

  it('rejects invalid authentication, role, unsupported scope, and client-generated IDs', async () => {
    const payload = {
      fullName: 'Synthetic Account',
      email: 'validation@example.invalid',
      role: 'REPORTING_USER',
    };
    for (const token of [undefined, 'Bearer invalid']) {
      const request = http().post('/api/v1/accounts');
      if (token) request.set('Authorization', token);
      await request.send(payload).expect(401);
    }
    for (const fields of [
      { role: 'UNSUPPORTED' },
      { fullName: '   ' },
      { email: 'invalid' },
      { estateId: randomUUID(), divisionId: randomUUID() },
      { companyUserId: 'USR-999' },
    ]) {
      await http()
        .post('/api/v1/accounts')
        .set('Authorization', 'Bearer ' + accessToken)
        .send({ ...payload, ...fields })
        .expect(400);
    }
  });

  it.each([
    ['SUPERVISOR', 'web', 'mobile'],
    ['DISEASE_EXPERT', 'web', 'mobile'],
    ['REPORTING_USER', 'web', 'mobile'],
    ['FIELD_WORKER', 'mobile', 'web'],
  ] as const)(
    'provisions and activates %s with access only through its approved application',
    async (role, allowed, denied) => {
      const result = await http()
        .post('/api/v1/accounts')
        .set('Authorization', 'Bearer ' + accessToken)
        .send({
          fullName: 'Synthetic Account',
          email: role.toLowerCase() + '@example.invalid',
          role,
        })
        .expect(201);
      const { id: createdId, companyUserId } = result.body as {
        id: string;
        companyUserId: string;
      };
      expect(result.body).toMatchObject({ status: 'pending' });
      const stored = await db.query(
        'SELECT role, is_active, (SELECT count(*) FROM organizational_assignments WHERE user_id=u.id) AS assignments FROM users u WHERE id=$1',
        [createdId],
      );
      expect(stored.rows).toEqual([
        { role, is_active: false, assignments: '0' },
      ]);

      const login = (application: 'web' | 'mobile') =>
        http()
          .post(base + '/login')
          .send({ companyUserId, password: credentials.password, application });
      expect(
        (
          await db.query('SELECT 1 FROM account_permissions WHERE user_id=$1', [
            createdId,
          ])
        ).rowCount,
      ).toBe(0);
      await login(allowed).expect(401);
      const activationToken = invitations.get(createdId);
      const checked = await http()
        .post(base + '/activation/verify')
        .send({ activationToken })
        .expect(200);
      expect(checked.body).toEqual({
        userId: createdId,
        companyUserId,
        fullName: expect.any(String),
        requiresMfaEnrollment: false,
      });
      await http()
        .post(base + '/activation/complete')
        .send({ activationToken, newPassword: credentials.password })
        .expect(200);
      await login(denied).expect(401);
      const signedIn = await login(allowed).expect(200);
      expect(signedIn.body).toMatchObject({
        user: { id: createdId, companyUserId, role },
      });
      const issued = signedIn.body as {
        accessToken: string;
        expiresIn: number;
      };
      const claims = new JwtService().decode<{
        iss: string;
        aud: string;
        sub: string;
        exp: number;
        iat: number;
      }>(issued.accessToken);
      expect(claims.sub).toBe(createdId);
      expect(claims.iss).toBe(process.env.JWT_ISSUER);
      expect(claims.aud).toBe(
        process.env.JWT_AUDIENCE + (allowed === 'mobile' ? '-mobile' : ''),
      );
      expect(claims.exp - claims.iat).toBe(issued.expiresIn);
      expect(issued.expiresIn).toBe(Number(process.env.JWT_ACCESS_TOKEN_TTL));
      const bearer = 'Bearer ' + issued.accessToken;
      await http()
        .get(base + '/me')
        .set('Authorization', bearer)
        .expect(200);
      await http()
        .post('/api/v1/accounts')
        .set('Authorization', bearer)
        .send({})
        .expect(403);
      await http()
        .post(base + '/logout')
        .set('Authorization', bearer)
        .expect(204);
      await http()
        .get(base + '/me')
        .set('Authorization', bearer)
        .expect(401);
    },
  );

  it('requires mobile reauthentication after revocation and never confers Review authority on a worker', async () => {
    const { rows } = await db.query<{ company_user_id: string; id: string }>(
      "SELECT id,company_user_id FROM users WHERE role='FIELD_WORKER' AND email='field_worker@example.invalid'",
    );
    expect(rows).toHaveLength(1);
    const worker = rows[0];
    const credentialsForWorker = {
      companyUserId: worker.company_user_id,
      password: credentials.password,
    };
    await http()
      .post(base + '/login')
      .send(credentialsForWorker)
      .expect(401);
    const login = async () => {
      const reply = await http()
        .post(base + '/login')
        .send({ ...credentialsForWorker, application: 'mobile' })
        .expect(200);
      return 'Bearer ' + (reply.body as { accessToken: string }).accessToken;
    };
    const first = await login();
    const profile = await http()
      .get(base + '/profile?userId=' + randomUUID())
      .set('Authorization', first)
      .expect(200);
    expect(profile.body).toMatchObject({
      role: 'FIELD_WORKER',
      companyUserId: (
        await db.query('select company_user_id from users where id=$1', [
          worker.id,
        ])
      ).rows[0].company_user_id,
    });
    expect(Object.keys(profile.body as object).sort()).toEqual([
      'companyUserId',
      'email',
      'fullName',
      'permissions',
      'role',
      'scopes',
    ]);
    for (const path of ['', '/statistics', '/' + worker.id])
      await http()
        .get('/api/v1/accounts' + path)
        .set('Authorization', first)
        .expect(403);
    const context = await http()
      .get(base + '/authorization-context')
      .set('Authorization', first)
      .expect(200);
    expect(context.body).toMatchObject({
      userId: worker.id,
      role: 'FIELD_WORKER',
      permissions: [],
      grants: [],
    });
    const estateId = randomUUID(),
      divisionId = randomUUID();
    await http()
      .post('/api/v1/internal/authorization/evaluate')
      .set('X-Review-Service-Key', serviceKey)
      .set('Authorization', first)
      .send({
        permission: 'review.queue.read_scoped',
        estateId,
        divisionId,
        workspaceEstateId: estateId,
        workspaceDivisionId: divisionId,
      })
      .expect(403);
    await http()
      .delete('/api/v1/accounts/' + worker.id + '/sessions')
      .set('Authorization', 'Bearer ' + accessToken)
      .expect(204);
    await http()
      .get(base + '/me')
      .set('Authorization', first)
      .expect(401);
    const second = await login();
    await http()
      .get(base + '/me')
      .set('Authorization', second)
      .expect(200);
    await http()
      .post(base + '/logout-all')
      .set('Authorization', second)
      .expect(204);
    await http()
      .get(base + '/me')
      .set('Authorization', second)
      .expect(401);
  });

  it('checks database expiry, Administrator revocation and deactivation on every request', async () => {
    const email = 'reporting_user@example.invalid';
    const account = await db.query<{ id: string; company_user_id: string }>(
      'SELECT id, company_user_id FROM users WHERE email=$1',
      [email],
    );
    const { id: subject, company_user_id: companyUserId } = account.rows[0];
    const signIn = () =>
      http()
        .post(base + '/login')
        .send({
          companyUserId,
          password: credentials.password,
          application: 'web',
        });
    const session = async () => {
      const response = await signIn().expect(200);
      return 'Bearer ' + (response.body as { accessToken: string }).accessToken;
    };
    const denied = (token: string) =>
      http()
        .get(base + '/me')
        .set('Authorization', token)
        .expect(401);
    const expired = await session();
    await db.query(
      "UPDATE identity_sessions SET created_at=now()-interval '2 minutes', expires_at=now()-interval '1 minute' WHERE user_id=$1 AND revoked_at IS NULL",
      [subject],
    );
    await denied(expired);
    const revoked = await session();
    await http()
      .delete('/api/v1/accounts/' + subject + '/sessions')
      .set('Authorization', 'Bearer ' + accessToken)
      .expect(204);
    await denied(revoked);
    const disabled = await session();
    await http()
      .post('/api/v1/accounts/' + subject + '/status')
      .set('Authorization', 'Bearer ' + accessToken)
      .send({ status: 'deactivated' })
      .expect(204);
    await denied(disabled);
    await signIn().expect(401);
    const history = await db.query<{ event: string }>(
      'SELECT event FROM management_events WHERE user_id=$1 ORDER BY created_at',
      [subject],
    );
    expect(history.rows.map((row) => row.event)).toEqual([
      'create',
      'revoke',
      'deactivated',
    ]);
  });

  it('rejects an expired activation proof and leaves the account pending', async () => {
    const result = await http()
      .post('/api/v1/accounts')
      .set('Authorization', 'Bearer ' + accessToken)
      .send({
        fullName: 'Synthetic Expired Invitation',
        email: 'expired-invitation@example.invalid',
        role: 'SUPERVISOR',
      })
      .expect(201);
    const { id: createdId } = result.body as { id: string };
    await db.query(
      "UPDATE password_proofs SET created_at=now()-interval '2 minutes', expires_at=now()-interval '1 minute' WHERE user_id=$1 AND purpose='activation'",
      [createdId],
    );
    const activationToken = invitations.get(createdId);
    await http()
      .post(base + '/activation/verify')
      .send({ activationToken })
      .expect(401);
    await http()
      .post(base + '/activation/complete')
      .send({ activationToken, newPassword: credentials.password })
      .expect(401);
    const stored = await db.query(
      'SELECT is_active, inactive_reason FROM users WHERE id=$1',
      [createdId],
    );
    expect(stored.rows).toEqual([
      { is_active: false, inactive_reason: 'pending' },
    ]);
  });

  it('rolls back the account and proof if writing the create audit fails', async () => {
    const email = 'rollback@example.invalid';
    await db.query(`
      CREATE FUNCTION public.identity_test_reject_create_audit() RETURNS trigger LANGUAGE plpgsql AS $audit_test$
      BEGIN
        IF NEW.event = 'create' AND EXISTS (
          SELECT 1 FROM users WHERE id = NEW.user_id AND email = 'rollback@example.invalid'
        ) THEN
          RAISE EXCEPTION 'Synthetic test audit failure';
        END IF;
        RETURN NEW;
      END;
      $audit_test$;
      CREATE TRIGGER identity_test_reject_create_audit
      BEFORE INSERT ON management_events FOR EACH ROW
      EXECUTE FUNCTION public.identity_test_reject_create_audit();
    `);
    try {
      const before = invitations.size;
      const proofs = await db.query(
        'SELECT count(*) AS total FROM password_proofs',
      );
      await http()
        .post('/api/v1/accounts')
        .set('Authorization', 'Bearer ' + accessToken)
        .send({
          fullName: 'Synthetic Transaction Failure',
          email,
          role: 'SUPERVISOR',
        })
        .expect(503);
      const users = await db.query('SELECT id FROM users WHERE email=$1', [
        email,
      ]);
      expect(users.rowCount).toBe(0);
      expect(
        (await db.query('SELECT count(*) AS total FROM password_proofs')).rows,
      ).toEqual(proofs.rows);
      expect(invitations.size).toBe(before);
    } finally {
      await db.query(
        'DROP TRIGGER identity_test_reject_create_audit ON management_events; DROP FUNCTION public.identity_test_reject_create_audit()',
      );
    }
  });

  it.each(['temporary', 'permanent', 'uncertain'])(
    'preserves synchronous compensation for %s delivery failure pending lifecycle approval',
    async (reason) => {
      const email = reason + '@example.invalid';
      await http()
        .post('/api/v1/accounts')
        .set('Authorization', 'Bearer ' + accessToken)
        .send({
          fullName: 'Synthetic Delivery Failure',
          email,
          role: 'SUPERVISOR',
        })
        .expect(503);
      const state = await db.query(
        "SELECT is_active, inactive_reason, p.consumed_at IS NOT NULL AS proof_consumed, EXISTS(SELECT 1 FROM management_events e WHERE e.user_id=u.id AND e.actor_id=$2 AND e.event='activation_delivery_failed') AS deactivation_audited FROM users u JOIN password_proofs p ON p.user_id=u.id WHERE u.email=$1",
        [email, id],
      );
      expect(state.rows).toEqual([
        {
          is_active: false,
          inactive_reason: 'deactivated',
          proof_consumed: true,
          deactivation_audited: true,
        },
      ]);
    },
  );

  it('creates distinct pending accounts concurrently and consumes activation once', async () => {
    const create = (email: string) =>
      http()
        .post('/api/v1/accounts')
        .set('Authorization', 'Bearer ' + accessToken)
        .send({
          fullName: 'Example',
          email,
          role: 'SUPERVISOR',
        })
        .expect(201);
    const created = await Promise.all([
      create('synthetic-one@example.invalid'),
      create('synthetic-two@example.invalid'),
    ]);
    const accounts = created.map(
      (r) => r.body as { id: string; companyUserId: string },
    );
    expect(new Set(accounts.map((r) => r.companyUserId)).size).toBe(2);
    const [account] = accounts;
    supervisorId = account.id;
    const activationToken = invitations.get(account.id);
    const verification = await http()
      .post(base + '/activation/verify')
      .send({ activationToken })
      .expect(200);
    expect(verification.body).toMatchObject({
      requiresMfaEnrollment: false,
    });
    const complete = () =>
      http()
        .post(base + '/activation/complete')
        .send({ activationToken, newPassword: credentials.password });
    const results = await Promise.all([complete(), complete()]);
    expect(results.map((r) => r.status).sort((a, b) => a - b)).toEqual([
      200, 401,
    ]);
    const login = async () => {
      const response = await http()
        .post(base + '/login')
        .send({ ...credentials, companyUserId: account.companyUserId })
        .expect(200);
      return 'Bearer ' + (response.body as { accessToken: string }).accessToken;
    };
    const token = await login();
    await http()
      .post('/api/v1/accounts')
      .set('Authorization', token)
      .send({})
      .expect(403);
    const status = (status: string) =>
      http()
        .post('/api/v1/accounts/' + account.id + '/status')
        .set('Authorization', 'Bearer ' + accessToken)
        .send({ status })
        .expect(204);
    await status('suspended');
    await status('active');
    await http()
      .get(base + '/me')
      .set('Authorization', token)
      .expect(401);
    const current = await login();
    const enrollmentAttempt = randomBytes(32).toString('base64url');
    await db.query(
      "INSERT INTO mfa_attempts (digest,user_id,purpose,version,expires_at) VALUES ($1,$2,'enrollment',0,now()+interval '1 minute')",
      [
        createHash('sha256').update(enrollmentAttempt).digest('hex'),
        supervisorId,
      ],
    );
    await http()
      .post(base + '/mfa/enrollment/start')
      .send({ enrollmentId: enrollmentAttempt })
      .expect(410);
    const loginAttempt = randomBytes(32).toString('base64url');
    await db.query(
      "INSERT INTO mfa_attempts (digest,user_id,purpose,version,expires_at) VALUES ($1,$2,'login',0,now()+interval '1 minute')",
      [createHash('sha256').update(loginAttempt).digest('hex'), supervisorId],
    );
    await http()
      .post(base + '/mfa/verify')
      .send({ challengeId: loginAttempt, code: '123456' })
      .expect(410);
    const forgot = await http()
      .post(base + '/password/forgot')
      .send({ companyUserId: account.companyUserId })
      .expect(200);
    const { recoveryId } = forgot.body as { recoveryId: string };
    const verify = () =>
      http()
        .post(base + '/password/recovery/verify')
        .send({ recoveryId, code: otp });
    const exchanged = await Promise.all([verify(), verify()]);
    expect(exchanged.map((r) => r.status).sort((a, b) => a - b)).toEqual([
      200, 401,
    ]);
    const winner = exchanged.find((r) => r.status === 200);
    if (!winner) throw new Error('No successful exchange');
    const { resetToken } = winner.body as { resetToken: string };
    const reset = () =>
      http()
        .post(base + '/password/reset')
        .send({ resetToken, newPassword: 'synthetic-reset-password' });
    const resets = await Promise.all([reset(), reset()]);
    expect(resets.map((r) => r.status).sort((a, b) => a - b)).toEqual([
      204, 401,
    ]);
    await http()
      .get(base + '/me')
      .set('Authorization', current)
      .expect(401);
  }, 30000);

  it('activates an Administrator without creating a session before MFA enrollment', async () => {
    const created = await http()
      .post('/api/v1/accounts')
      .set('Authorization', 'Bearer ' + accessToken)
      .send({
        fullName: 'Synthetic Activated Administrator',
        email: 'synthetic.admin@example.invalid',
        role: 'ADMINISTRATOR',
      })
      .expect(201);
    const account = created.body as { id: string; companyUserId: string };
    const provisioned = await db.query(
      "SELECT p.permission FROM account_permissions p JOIN management_events e USING(user_id) JOIN users u ON u.id=p.user_id WHERE p.user_id=$1 AND e.actor_id=$2 AND e.event='administrator_management_provisioned' AND p.revoked_at IS NULL AND NOT u.is_active AND u.inactive_reason='pending'",
      [account.id, id],
    );
    expect(provisioned.rows).toEqual([{ permission: 'identity.users.manage' }]);
    const activationToken = invitations.get(account.id);
    const verification = await http()
      .post(base + '/activation/verify')
      .send({ activationToken })
      .expect(200);
    expect(verification.body).toEqual({
      userId: account.id,
      companyUserId: account.companyUserId,
      fullName: 'Synthetic Activated Administrator',
      requiresMfaEnrollment: true,
    });
    await http()
      .post(base + '/activation/complete')
      .send({
        activationToken,
        newPassword: credentials.password,
      })
      .expect(200)
      .expect({ status: 'activated' });
    await http()
      .post(base + '/login')
      .send({ ...credentials, companyUserId: account.companyUserId })
      .expect(403);

    const grant = randomBytes(32).toString('base64url');
    await db.query(
      "INSERT INTO mfa_enrollment_grants (digest,user_id,purpose,expires_at) VALUES ($1,$2,'initial',now()+interval '1 minute')",
      [createHash('sha256').update(grant).digest('hex'), account.id],
    );
    const login = await http()
      .post(base + '/login')
      .send({
        ...credentials,
        companyUserId: account.companyUserId,
        enrollmentAuthorization: grant,
      })
      .expect(200);
    expect(login.body).toMatchObject({
      status: 'mfa_enrollment_required',
      enrollment: { enrollmentId: expect.any(String) },
    });
    expect(login.body.accessToken).toBeUndefined();
    const { enrollmentId } = (
      login.body as {
        enrollment: { enrollmentId: string };
      }
    ).enrollment;
    const setup = await http()
      .post(base + '/mfa/enrollment/start')
      .send({ enrollmentId })
      .expect(200);
    const { setupKey: secret, qrCodeImage } = setup.body as {
      setupKey: string;
      qrCodeImage: string;
    };
    expect(qrCodeImage.startsWith('data:image/png;base64,')).toBe(true);
    const confirm = (code: string) =>
      http()
        .post(base + '/mfa/enrollment/confirm')
        .send({ enrollmentId, code });
    const epoch = Math.floor(Date.now() / 30000) * 30;
    const accepted = await Promise.all(
      [-30, 0, 30].map((delta) => generate({ secret, epoch: epoch + delta })),
    );
    let expired = epoch - 120;
    while (accepted.includes(await generate({ secret, epoch: expired })))
      expired -= 30;
    await confirm(await generate({ secret, epoch: expired })).expect(401);
    const wrong = ['000000', '111111', '222222', '333333'].find(
      (value) => !accepted.includes(value),
    )!;
    await confirm(wrong).expect(401);
    const step = Math.floor(Date.now() / 30000) * 30;
    const enrolled = await confirm(
      await generate({ secret, epoch: step - 30 }),
    ).expect(200);
    expect(typeof enrolled.body.session.accessToken).toBe('string');
    const next = await http()
      .post(base + '/login')
      .send({ ...credentials, companyUserId: account.companyUserId })
      .expect(200);
    expect(next.body.status).toBe('mfa_required');
    expect(next.body.enrollment).toBeUndefined();
    expect(next.body.accessToken).toBeUndefined();
    const verified = await http()
      .post(base + '/mfa/verify')
      .send({
        challengeId: next.body.challenge.challengeId,
        code: await generate({ secret, epoch: step }),
      })
      .expect(200);
    expect(verified.body.user.id).toBe(account.id);
    const context = await http()
      .get(base + '/authorization-context')
      .set('Authorization', 'Bearer ' + verified.body.accessToken)
      .expect(200);
    expect(context.body).toMatchObject({
      role: 'ADMINISTRATOR',
      permissions: ['identity.users.manage'],
      grants: [],
      authenticationMethods: ['pwd', 'otp'],
    });
  });

  it('requires a live Review grant and exact pair, rejects cross-account revocation, and emits invalidations', async () => {
    const user = (
      await db.query<{ id: string; company_user_id: string }>(
        "SELECT id,company_user_id FROM users WHERE role='SUPERVISOR' AND is_active AND id=$1",
        [supervisorId],
      )
    ).rows[0];
    const estateId = randomUUID(),
      divisionId = randomUUID(),
      other = randomUUID(),
      assignment = randomUUID();
    await db.query(
      "INSERT INTO estates(id,code) VALUES ($1,'EST-001'),($2,'EST-002')",
      [estateId, other],
    );
    await db.query(
      "INSERT INTO divisions(id,estate_id,code) VALUES ($1,$2,'test')",
      [divisionId, estateId],
    );
    const insert =
      'INSERT INTO organizational_assignments(id,user_id,estate_id,division_id) VALUES ($1,$2,$3,$4)';
    await expect(
      db.query(insert, [assignment, user.id, other, divisionId]),
    ).rejects.toMatchObject({ code: '23503' });
    const path = '/api/v1/accounts/' + user.id + '/review-grants';
    const admin = 'Bearer ' + accessToken;
    await http()
      .get('/api/v1/accounts/' + id + '/review-grants')
      .set('Authorization', admin)
      .expect(403);
    const original = await http()
      .get(path)
      .set('Authorization', admin)
      .expect(200);
    const version = (original.body as { version: number }).version;
    const grant = {
      estateId,
      divisionId,
      permission: 'review.queue.read_scoped',
    };
    const put = (version: number, grants: unknown[]) =>
      http().put(path).set('Authorization', admin).send({ version, grants });
    const deniedKeys = [
      'review.details.read_scoped',
      'review.history.read',
      'review.history.read_scoped',
      'review.queue.read',
      'capture.observation.submit',
      'identity.users.manage',
      'review.unknown.action',
    ];
    for (const permission of deniedKeys)
      await put(version, [{ ...grant, permission }]).expect(400);
    await put(version, [{ ...grant, estateId: other }]).expect(409);
    const accepted = await put(version, [grant]).expect(200);
    const next = (accepted.body as { version: number }).version;
    const authorityState = async () =>
      (
        await db.query<{ version: number; events: number; latest: number }>(
          "SELECT u.authorization_version AS version, count(e.id)::int AS events, max(e.version) AS latest FROM users u LEFT JOIN identity_outbox e ON e.user_id=u.id AND e.event='identity.authorization.changed' WHERE u.id=$1 GROUP BY u.id",
          [user.id],
        )
      ).rows[0];
    const committed = await authorityState();
    expect(committed.latest).toBe(next);
    expect(committed.version).toBeGreaterThan(version);
    await put(version, []).expect(409);
    await put(next, [{ ...grant, estateId: other }]).expect(409);
    expect(await authorityState()).toEqual(committed);

    const login = await http()
      .post(base + '/login')
      .send({
        companyUserId: user.company_user_id,
        password: 'synthetic-reset-password',
      })
      .expect(200);
    const token =
      'Bearer ' + (login.body as { accessToken: string }).accessToken;
    const context = await http()
      .get(base + '/authorization-context')
      .set('Authorization', token)
      .expect(200);
    const { sessionId } = context.body as { sessionId: string };
    await http()
      .delete(base + '/sessions/' + sessionId)
      .set('Authorization', 'Bearer ' + accessToken)
      .expect(204);
    const evaluate = (fields: Record<string, string> = {}, key = serviceKey) =>
      http()
        .post('/api/v1/internal/authorization/evaluate')
        .set('X-Review-Service-Key', key)
        .set('Authorization', token)
        .send({
          estateId,
          divisionId,
          workspaceEstateId: estateId,
          workspaceDivisionId: divisionId,
          permission: 'review.queue.read_scoped',
          ...fields,
        });
    await evaluate({}, 'invalid').expect(403);
    // Correct length and encoding cannot establish another workload as Review.
    await evaluate({}, randomBytes(32).toString('base64url')).expect(403);
    await http()
      .post('/api/v1/internal/authorization/evaluate')
      .set('Authorization', token)
      .send({})
      .expect(403);
    await http()
      .post('/api/v1/internal/authorization/evaluate')
      .set('X-Review-Service-Key', serviceKey)
      .send({})
      .expect(401);
    const decision = await evaluate().expect(200);
    expect(decision.body).toMatchObject({
      allowed: true,
      sessionId,
      userId: user.id,
      authorizationVersion: next,
      role: 'SUPERVISOR',
      ...grant,
    });
    for (const permission of deniedKeys)
      await evaluate({ permission }).expect(400);
    const unknownDivision = randomUUID();
    await evaluate({
      divisionId: unknownDivision,
      workspaceDivisionId: unknownDivision,
    }).expect(403);
    await evaluate({ divisionId: 'invalid' }).expect(400);
    await evaluate({ permission: 'review.details.read' }).expect(403);
    await evaluate({ workspaceEstateId: other }).expect(403);
    await evaluate({ estateId: other }).expect(403);
    await evaluate({ userId: id }).expect(400);
    const newDivision = randomUUID();
    await db.query(
      "INSERT INTO divisions(id,estate_id,code) VALUES ($1,$2,'new')",
      [newDivision, other],
    );
    const moved = await put(next, [
      { ...grant, estateId: other, divisionId: newDivision },
    ]).expect(200);
    await evaluate().expect(401);
    const fresh = await http()
      .post(base + '/login')
      .send({
        companyUserId: user.company_user_id,
        password: 'synthetic-reset-password',
      })
      .expect(200);
    const movedToken =
      'Bearer ' + (fresh.body as { accessToken: string }).accessToken;
    const checkMoved = (estateId: string, divisionId: string) =>
      http()
        .post('/api/v1/internal/authorization/evaluate')
        .set('X-Review-Service-Key', serviceKey)
        .set('Authorization', movedToken)
        .send({
          estateId,
          divisionId,
          workspaceEstateId: estateId,
          workspaceDivisionId: divisionId,
          permission: grant.permission,
        });
    await checkMoved(estateId, divisionId).expect(403);
    await checkMoved(other, newDivision).expect(200);
    const revoked = await put(
      (moved.body as { version: number }).version,
      [],
    ).expect(200);
    await checkMoved(other, newDivision).expect(401);
    expect((await authorityState()).latest).toBe(
      (revoked.body as { version: number }).version,
    );
    await evaluate().expect(401);
    const events = await db.query(
      "SELECT id FROM identity_outbox WHERE user_id=$1 AND event='identity.authorization.changed'",
      [user.id],
    );
    expect(events.rows.length).toBeGreaterThan(0);
  });
  it('rejects expired challenges and disabled accounts', async () => {
    const response = await http()
      .post(base + '/login')
      .send(credentials)
      .expect(200);
    const { challengeId } = (
      response.body as { challenge: { challengeId: string } }
    ).challenge;
    await db.query(
      "UPDATE mfa_attempts SET expires_at = now() - interval '1 second' WHERE digest = $1",
      [createHash('sha256').update(challengeId).digest('hex')],
    );
    await http()
      .post(base + '/mfa/verify')
      .send({ challengeId, code: '000000' })
      .expect(410);
    await db.query('UPDATE users SET is_active = false WHERE id = $1', [id]);
    try {
      await http()
        .post(base + '/login')
        .send(credentials)
        .expect(401);
      await http()
        .get(base + '/me')
        .set('Authorization', `Bearer ${accessToken}`)
        .expect(401);
    } finally {
      await db.query('UPDATE users SET is_active = true WHERE id = $1', [id]);
    }
  });

  it('commits failures across references, then consumes recovery once and invalidates the old token', async () => {
    const code = await generate({ secret: setupKey, epoch: challengeTime });
    for (let index = 0; index < 2; index++) {
      const response = await http()
        .post(base + '/login')
        .send(credentials)
        .expect(200);
      const { challengeId } = (
        response.body as { challenge: { challengeId: string } }
      ).challenge;
      // The prior accepted step is necessarily a replay even across process-independent references.
      for (let attempt = 0; attempt < 5; attempt++) {
        const failed = await http()
          .post(base + '/mfa/verify')
          .send({ challengeId, code });
        expect([401, 429]).toContain(failed.status);
      }
    }
    const budget = await db.query<{ failures: number }>(
      "SELECT failures FROM mfa_rate_limits WHERE user_id = $1 AND purpose = 'totp'",
      [id],
    );
    expect(budget.rows[0].failures).toBe(10);
    await app.close();
    await startApp();
    const restarted = await http()
      .post(base + '/login')
      .send(credentials)
      .expect(200);
    const { challengeId } = (
      restarted.body as { challenge: { challengeId: string } }
    ).challenge;
    await http()
      .post(base + '/mfa/verify')
      .send({ challengeId, code })
      .expect(429);
    const recover = await Promise.all(
      [1, 2].map(() =>
        http()
          .post(base + '/mfa/recover')
          .send({ ...credentials, recoveryCode }),
      ),
    );
    expect(
      recover.map((response) => response.status).sort((a, b) => a - b),
    ).toEqual([200, 401]);
    await http()
      .get(base + '/me')
      .set('Authorization', `Bearer ${accessToken}`)
      .expect(401);
  });

  it('limits recovery guesses, changes a password once and revokes current sessions', async () => {
    const { company_user_id: companyUserId } = (
      await db.query<{ company_user_id: string }>(
        "SELECT company_user_id FROM users WHERE role='SUPERVISOR' AND is_active AND id=$1",
        [supervisorId],
      )
    ).rows[0];
    const forgot = await http()
      .post(base + '/password/forgot')
      .send({ companyUserId })
      .expect(200);
    const { recoveryId } = forgot.body as { recoveryId: string };
    for (let i = 0; i < 5; i++)
      await http()
        .post(base + '/password/recovery/verify')
        .send({ recoveryId, code: otp === '000000' ? '111111' : '000000' })
        .expect(401);
    await http()
      .post(base + '/password/recovery/verify')
      .send({ recoveryId, code: otp })
      .expect(401);
    const currentPassword = 'synthetic-reset-password';
    const login = await http()
      .post(base + '/login')
      .send({ companyUserId, password: currentPassword })
      .expect(200);
    const token =
      'Bearer ' + (login.body as { accessToken: string }).accessToken;
    await http()
      .post(base + '/password/change')
      .set('Authorization', token)
      .send({ currentPassword, newPassword: 'synthetic-changed-password' })
      .expect(204);
    await http()
      .get(base + '/me')
      .set('Authorization', token)
      .expect(401);
    await http()
      .post(base + '/login')
      .send({ companyUserId, password: currentPassword })
      .expect(401);
  });
  it('atomically limits concurrent reservations across independent runtime clients', async () => {
    const clients = [0, 1, 2].map(
      () =>
        new Client({
          connectionString: isolatedUrl(runtime, 'identity_runtime'),
        }),
    );
    await Promise.all(clients.map((c) => c.connect()));
    try {
      const config = new ConfigService({
        JWT_SECRET: process.env.JWT_SECRET,
        JWT_ISSUER: 'test',
        JWT_AUDIENCE: 'test',
        LOGIN_RATE_LIMIT: '2',
      });
      const results = await Promise.all(
        clients.map((c) =>
          new DrizzleLoginProtection(drizzle(c, { schema }), config).reserve(
            'TEST-LIMIT',
          ),
        ),
      );
      expect(results.filter(Boolean)).toHaveLength(2);
    } finally {
      await Promise.all(clients.map((c) => c.end()));
    }
  });
  it('retains existing privilege boundaries and limits new privileges', async () => {
    const probe = new Client({
      connectionString: isolatedUrl(runtime, 'identity_runtime'),
    });
    await probe.connect();
    try {
      const { rows } = await probe.query<Record<string, boolean>>(`SELECT
        has_table_privilege('public.users', 'SELECT') AS users_read,has_table_privilege('public.security_events','SELECT') AS security_read,has_table_privilege('public.account_permissions','INSERT') AS permission_write,has_table_privilege('public.identity_outbox','UPDATE') AS publish,
        has_table_privilege('public.mfa_enrollment_grants', 'INSERT') AS grant_create,
        has_column_privilege('public.mfa_enrollment_grants', 'consumed_at', 'UPDATE') AS grant_consume,
        has_table_privilege('public.mfa_attempts', 'DELETE') AS attempts_delete,
        has_schema_privilege('public', 'CREATE') AS schema_create,
        has_schema_privilege('drizzle', 'USAGE') AS journal_usage,
        has_table_privilege('public.mfa_audit_events', 'SELECT') AS audit_read
      `);
      expect(rows[0]).toEqual({
        users_read: true,
        security_read: false,
        permission_write: false,
        publish: false,
        grant_create: false,
        grant_consume: true,
        attempts_delete: false,
        schema_create: false,
        journal_usage: false,
        audit_read: false,
      });
    } finally {
      await probe.end();
    }
  });
});
