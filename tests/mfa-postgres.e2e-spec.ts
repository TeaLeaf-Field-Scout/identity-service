import { drizzle } from 'drizzle-orm/node-postgres';
import { ConfigService } from '@nestjs/config';
import * as schema from '../src/infrastructure/database/schema';
import { DrizzleLoginProtection } from '../src/infrastructure/repositories/drizzle-login-protection';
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
    !!url.search || !!url.hash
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

  async function startApp() {
    const module = await Test.createTestingModule({
      imports: [AppModule],
    })
      .overrideProvider(DELIVERY)
      .useValue({
        sendActivation: async (user: string, _email: string, token: string) => {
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
    await app.init();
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
      [
        createHash('sha256').update(wrongPurposeGrant).digest('hex'),
        id,
      ],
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

  it('creates distinct pending accounts concurrently and consumes activation once', async () => {
    const create = () =>
      http()
        .post('/api/v1/accounts')
        .set('Authorization', 'Bearer ' + accessToken)
        .send({
          fullName: 'Example',
          email: 'synthetic@example.invalid',
          role: 'SUPERVISOR',
        })
        .expect(201);
    const created = await Promise.all([create(), create()]);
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
      [createHash('sha256').update(enrollmentAttempt).digest('hex'), supervisorId],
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
    const activationToken = invitations.get(account.id);
    const verification = await http()
      .post(base + '/activation/verify')
      .send({ activationToken })
      .expect(200);
    expect(verification.body).toMatchObject({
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
