import { MFA_STORE, type MfaStore } from '../src/application/ports/mfa.port';
import { installHttpPolicy } from '../src/http-policy';
import { spawn } from 'node:child_process';
import { resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { MfaCryptoService } from '../src/infrastructure/security/mfa-crypto.service';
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
  const contacts = new Map<string, string>();
  const invitations = new Map<string, string>();
  let supervisorId: string;
  let grantOnly: string;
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
        sendSecurityNotice: async (
          _id: string,
          _address: string,
          kind: string,
        ) => {
          contacts.set(kind, 'captured');
          if (kind === 'password_changed')
            throw new IdentityDeliveryError('uncertain');
        },
        sendContact: async (recipient: string, kind: string, value: string) => {
          if (recipient === 'fail@example.invalid')
            throw new IdentityDeliveryError();
          contacts.set(kind, value);
        },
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
    installHttpPolicy(app, 'test', 'http://127.0.0.1:15173');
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
    await db.query(
      'INSERT INTO account_permissions(user_id,permission) SELECT $1,key FROM unnest($2::text[]) key',
      [
        id,
        [
          'identity.organization.manage',
          'identity.audit.read',
          'identity.staff.manage',
          'identity.settings.manage',
          'identity.roles.manage',
        ],
      ],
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
    const profile = await http()
      .get(base + '/profile')
      .set('Authorization', 'Bearer ' + accessToken)
      .expect(200);
    expect(profile.body).toEqual({
      companyUserId: credentials.companyUserId,
      fullName: 'Test Administrator',
      email: null,
      role: 'ADMINISTRATOR',
      mfaEnrolled: true,
      permissions: expect.any(Array),
      scopes: expect.any(Array),
    });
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

  it('isolates alerts, pages unread results and records concurrent reads exactly once', async () => {
    const path = base + '/security-alerts',
      auth = { Authorization: 'Bearer ' + accessToken };
    const ids = [randomUUID(), randomUUID(), randomUUID()];
    await db.query(
      "insert into security_events(id,user_id,event) values ($1,$4,'session_created'),($2,$4,'session_created'),($3,(select id from users where id<>$4 limit 1),'password_verified')",
      [...ids, id],
    );
    await http().get(path).expect(401);
    await http()
      .get(path + '?userId=' + id)
      .set(auth)
      .expect(400);
    await http()
      .get(path + '?pageSize=51')
      .set(auth)
      .expect(400);
    const page = async (n: number) =>
      (
        await http()
          .get(path + '?unread=true&pageSize=1&page=' + n)
          .set(auth)
          .expect(200)
      ).body as { unreadCount: number; items: { id: string }[] };
    const first = await page(1);
    expect(first.items).toHaveLength(1);
    expect(first.items[0].id).not.toEqual((await page(2)).items[0].id);
    expect(Object.keys(first.items[0]).sort()).toEqual([
      'event',
      'id',
      'occurredAt',
      'read',
    ]);
    const mark = (key: string) =>
      http()
        .put(path + '/' + key + '/read')
        .set(auth);
    await mark(ids[2]).expect(404);
    await Promise.all(
      [1, 2, 3].map(() => mark(ids[0]).expect(200, { id: ids[0], read: true })),
    );
    await mark(ids[0]).expect(200);
    expect((await page(1)).unreadCount).toBe(first.unreadCount - 1);
    expect(
      (
        await db.query(
          'select * from security_alert_receipts where event_id=any($1::uuid[])',
          [ids],
        )
      ).rowCount,
    ).toBe(1);
    expect(
      (
        await db.query(
          'select * from security_events where id=any($1::uuid[])',
          [ids],
        )
      ).rowCount,
    ).toBe(3);
  });
  it('requires current management and roles authority plus session MFA for permission reads', async () => {
    const path = '/api/v1/accounts/' + id + '/permissions',
      auth = { Authorization: 'Bearer ' + accessToken };
    await http().get(path).expect(401);
    const grants = await http().get(path).set(auth).expect(200);
    expect(grants.body).toContainEqual({
      permission: 'identity.roles.manage',
      estateCode: null,
      divisionCode: null,
      effective: true,
    });
    await db.query('BEGIN');
    try {
      const testSession = randomUUID();
      await db.query(
        "insert into identity_sessions(id,user_id,role,authorization_version,expires_at) select $1,id,role,authorization_version,now()+interval '5 minutes' from users where id=$2",
        [testSession, id],
      );
      const read = () =>
        db.query(
          "select public.identity_inbox($1,$2,'assignedPermissions',jsonb_build_object('id',$1::uuid))",
          [id, testSession],
        );
      await db.query('SAVEPOINT no_mfa');
      await expect(read()).rejects.toMatchObject({ code: 'PT403' });
      await db.query('ROLLBACK TO no_mfa');
      await db.query(
        'update identity_sessions set revoked_at=now() where id=$1',
        [testSession],
      );
      await expect(read()).rejects.toMatchObject({ code: 'PT401' });
    } finally {
      await db.query('ROLLBACK');
    }
    for (const permission of [
      'identity.roles.manage',
      'identity.users.manage',
    ]) {
      await db.query('BEGIN');
      try {
        await db.query(
          'update account_permissions set revoked_at=now() where user_id=$1 and permission=$2 and revoked_at is null',
          [id, permission],
        );
        const sid = randomUUID();
        await db.query(
          "insert into identity_sessions(id,user_id,role,authorization_version,expires_at) select $1,id,role,authorization_version,now()+interval '5 minutes' from users where id=$2",
          [sid, id],
        );
        await db.query(
          "insert into mfa_audit_events(id,user_id,event,occurred_at) values ($1,$2,'verified',now()-interval '1 second')",
          [sid, id],
        );
        await expect(
          db.query(
            "select public.identity_inbox($1,$2,'assignedPermissions',jsonb_build_object('id',$1::uuid))",
            [id, sid],
          ),
        ).rejects.toMatchObject({ code: 'PT403' });
      } finally {
        await db.query('ROLLBACK');
      }
    }
  });
  it('isolates personal settings, filters history and rejects conflicting or protected edits', async () => {
    const headers = { Authorization: 'Bearer ' + accessToken };
    const path = base + '/profile';
    const info = await http()
      .get(path + '/details')
      .set(headers)
      .expect(200);
    const initial = info.body as { fullName: string; version: number };
    const body = {
      fullName: initial.fullName,
      preferredLanguage: 'en',
      version: initial.version,
    };
    await http()
      .put(path)
      .set(headers)
      .send({ ...body, role: 'SUPERVISOR' })
      .expect(400);
    await http()
      .put(path)
      .set(headers)
      .send({ ...body, email: 'other@example.invalid' })
      .expect(400);
    await http()
      .put(path)
      .set(headers)
      .send({ ...body, phone: 'invalid' })
      .expect(400);
    await http().put(path).set(headers).send(body).expect(200);
    await http().put(path).set(headers).send(body).expect(409);
    const prefs = base + '/notification-preferences';
    const original = await http().get(prefs).set(headers).expect(200);
    expect(original.body).toMatchObject({ version: 1, weeklySummary: false });
    const change = { ...(original.body as object), deviceSessionAlerts: true };
    await http().put(prefs).set(headers).send(change).expect(200);
    await http().put(prefs).set(headers).send(change).expect(409);
    for (const endpoint of ['/login-history', '/security-history']) {
      await http()
        .get(base + endpoint)
        .expect(401);
      await http()
        .get(base + endpoint + '?userId=' + randomUUID())
        .set(headers)
        .expect(400);
      const res = await http()
        .get(base + endpoint + '?pageSize=1')
        .set(headers)
        .expect(200);
      const items = (res.body as { items: object[] }).items;
      expect(items).toHaveLength(1);
      expect(Object.keys(items[0]).sort()).toEqual(
        endpoint === '/login-history'
          ? ['signedInAt']
          : ['event', 'occurredAt'],
      );
    }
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
      mfaEnrolled: false,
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
      'mfaEnrolled',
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
    const { sessionId, expiresAt } = context.body as {
      sessionId: string;
      expiresAt: string;
    };
    const stored = await db.query<{ created_at: Date; expires_at: Date }>(
      'SELECT created_at, expires_at FROM identity_sessions WHERE id=$1 AND user_id=$2',
      [sessionId, worker.id],
    );
    expect(stored.rows).toHaveLength(1);
    expect(expiresAt).toBe(stored.rows[0].expires_at.toISOString());
    await http()
      .delete(base + '/sessions/' + sessionId)
      .set('Authorization', 'Bearer ' + accessToken)
      .expect(204);
    const own = await http()
      .get(base + '/sessions')
      .set('Authorization', first)
      .expect(200);
    expect(own.body).toContainEqual({
      id: sessionId,
      createdAt: stored.rows[0].created_at.toISOString(),
      expiresAt,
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

  it('denies self-lockout even with an uppercase UUID', async () => {
    for (const status of ['suspended', 'deactivated']) {
      await http()
        .post('/api/v1/accounts/' + id.toUpperCase() + '/status')
        .set('Authorization', 'Bearer ' + accessToken)
        .send({ status })
        .expect(403);
    }
    await http()
      .get('/api/v1/accounts/statistics')
      .set('Authorization', 'Bearer ' + accessToken)
      .expect(200);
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
      const failed = await db.query<{ id: string }>(
        'SELECT id FROM users WHERE email=$1',
        [email],
      );
      await http()
        .post('/api/v1/accounts/' + failed.rows[0].id + '/status')
        .set('Authorization', 'Bearer ' + accessToken)
        .send({ status: 'active' })
        .expect(409);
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
    grantOnly = 'Bearer ' + (verified.body as { accessToken: string }).accessToken;
    await http()
      .get('/api/v1/estates')
      .set('Authorization', 'Bearer ' + verified.body.accessToken)
      .expect(403);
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
    const initial = (original.body as { version: number }).version;
    const grant = {
      estateId,
      divisionId,
      permission: 'review.queue.read_scoped',
    };
    const put = (version: number, grants: unknown[]) =>
      http().put(path).set('Authorization', admin).send({ version, grants });
    const membership = '/api/v1/accounts/' + user.id + '/assignments';
    const assign = (auth: string, version: number, pairs: unknown[]) =>
      http().put(membership).set('Authorization', auth)
        .send({ version, pairs, reason: 'Synthetic scope setup' });
    const pair = { estateId, divisionId };
    const grantAsManager = (version: number) =>
      http().put(path).set('Authorization', grantOnly).send({ version, grants: [grant] });
    const evidence = async () => (await db.query(
      `select authorization_version,
        (select count(*) from organizational_assignments where user_id=$1) as pairs,
        (select count(*) from scoped_grants g join organizational_assignments a on a.id=g.assignment_id where a.user_id=$1) as grants,
        (select count(*) from management_events where user_id=$1 and event='review_grants') as events
        from users where id=$1`, [user.id],
    )).rows[0] as { authorization_version: number; pairs: string; grants: string; events: string };
    const before = await evidence();
    await http().put(path).send({ version: initial, grants: [grant] }).expect(401);
    await assign(grantOnly, initial, [pair]).expect(403);
    await grantAsManager(initial).expect(409);
    await put(initial, [grant]).expect(409);
    expect(await evidence()).toEqual(before);
    // Earlier tests relied on the grant writer implicitly creating membership.
    const linked = await assign(admin, initial, [pair]).expect(200);
    const assignedVersion = (linked.body as { version: number }).version;
    const saved = await grantAsManager(assignedVersion).expect(200);
    const version = (saved.body as { version: number }).version;
    expect(await evidence()).toEqual({
      authorization_version: version, pairs: String(Number(before.pairs) + 1),
      grants: String(Number(before.grants) + 1), events: String(Number(before.events) + 1),
    });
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
    await put(version, [
      grant,
      { ...grant, divisionId: divisionId.toUpperCase() },
    ]).expect(409);
    const race = await Promise.all([
      put(version, [grant]),
      put(version, [grant]),
    ]);
    expect(
      race.map((response) => response.status).sort((a, b) => a - b),
    ).toEqual([200, 409]);
    const accepted = race.find((response) => response.status === 200)!;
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
    const beforeMissing = await evidence();
    const secondPair = { estateId: other, divisionId: newDivision };
    await put(next, [grant, { ...grant, ...secondPair }]).expect(409);
    expect(await evidence()).toEqual(beforeMissing);
    await evaluate().expect(200);
    const expanded = await assign(admin, next, [pair, secondPair]).expect(200);
    const moved = await put((expanded.body as { version: number }).version, [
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
    const both = await put((revoked.body as { version: number }).version, [
      grant,
      { ...grant, permission: 'review.details.read' },
    ]).expect(200);
    const rows = await db.query(
      'SELECT id FROM organizational_assignments WHERE user_id=$1 AND estate_id=$2 AND division_id=$3 AND revoked_at IS NULL',
      [user.id, estateId, divisionId],
    );
    expect(rows.rowCount).toBe(1);
    const empty = await put((both.body as { version: number }).version, []).expect(200);
    const current = (empty.body as { version: number }).version;
    const [remove, replace] = await Promise.all([
      assign(admin, current, [secondPair]), put(current, [grant]),
    ]);
    expect([remove.status, replace.status].sort((a, b) => a - b)).toEqual([200, 409]);
    if (remove.status === 409)
      await assign(admin, (replace.body as { version: number }).version, [secondPair]).expect(200);
    const final = await evidence();
    await put(final.authorization_version, [grant]).expect(409);
    expect(await evidence()).toEqual(final);
    expect((await db.query(
      'SELECT FROM scoped_grants g JOIN organizational_assignments a ON a.id=g.assignment_id WHERE a.user_id=$1 AND a.division_id=$2 AND g.revoked_at IS NULL',
      [user.id, divisionId],
    )).rowCount).toBe(0);
  });
  it('manages catalog, exact pair sets and scoped revocation without implied grants', async () => {
    const auth = { Authorization: 'Bearer ' + accessToken };
    const path = '/api/v1';
    const reason = 'Synthetic validation';
    const estate = {
      name: '  Test   Organization ',
      region: 'Hill',
      status: 'active',
      reason,
    };
    const create = () =>
      http()
        .post(path + '/estates')
        .set(auth)
        .send(estate);
    await http()
      .get(path + '/estates')
      .expect(401);
    const e = (await create().expect(201)).body as { id: string; code: string };
    expect(e.code).toMatch(/^EST-\d{3,}$/);
    await create().expect(409);
    const page = await http()
      .get(path + '/estates?search=organization&pageSize=1')
      .set(auth)
      .expect(200);
    expect(page.body).toMatchObject({
      total: 1,
      items: [{ id: e.id, name: 'Test Organization' }],
    });
    const update = () =>
      http()
        .put(path + '/estates/' + e.id)
        .set(auth)
        .send({ ...estate, name: 'Revised Estate', version: 1 });
    const race = await Promise.all([update(), update()]);
    expect(race.map((r) => r.status).sort((a, b) => a - b)).toEqual([200, 409]);
    const d = (
      await http()
        .post(path + '/divisions')
        .set(auth)
        .send({ name: 'North', estateId: e.id, status: 'active', reason })
        .expect(201)
    ).body as { id: string; code: string };
    expect(d.code).toMatch(/^DIV-\d{3,}$/);
    await http()
      .put(path + '/divisions/' + d.id)
      .set(auth)
      .send({
        name: 'North',
        estateId: e.id,
        status: 'active',
        reason,
        version: 1,
      })
      .expect(400);
    await http()
      .get(path + '/divisions?estateId=' + e.id)
      .set(auth)
      .expect(200);
    const extra = (
      await db.query<{ id: string }>(
        "INSERT INTO divisions(estate_id,code) SELECT $1,'LAB-'||n FROM generate_series(1,99) n RETURNING id",
        [e.id],
      )
    ).rows;
    const pairs = [d, ...extra].map((x) => ({
      estateId: e.id,
      divisionId: x.id,
    }));
    for (const role of [
      'SUPERVISOR',
      'REPORTING_USER',
      'DISEASE_EXPERT',
      'FIELD_WORKER',
    ]) {
      const subject = (
        await db.query<{ id: string }>(
          "INSERT INTO users(company_user_id,full_name,password_hash,role) VALUES($1,'Synthetic scope','placeholder',$2) RETURNING id",
          [
            'USR-9900' +
              [
                'SUPERVISOR',
                'REPORTING_USER',
                'DISEASE_EXPERT',
                'FIELD_WORKER',
              ].indexOf(role),
            role,
          ],
        )
      ).rows[0].id;
      const route = path + '/accounts/' + subject;
      const members = route + '/assignments';
      const put = (version: number, items: unknown[]) =>
        http().put(members).set(auth).send({ version, pairs: items, reason });
      await put(1, [...pairs, pairs[0]]).expect(400);
      await put(1, [pairs[0], pairs[0]]).expect(409);
      await put(1, [{ ...pairs[0], estateId: randomUUID() }]).expect(409);
      await put(1, [[pairs[0]]]).expect(400);
      const race = await Promise.all([put(1, pairs), put(1, pairs)]);
      expect(race.map((r) => r.status).sort((a, b) => a - b)).toEqual([
        200, 409,
      ]);
      const assigned = race.find((r) => r.status === 200)!.body as {
        version: number;
        pairs: object[];
      };
      expect(assigned.pairs).toHaveLength(100);
      const filtered = await http()
        .get(path + '/accounts?estateId=' + e.id + '&divisionId=' + d.id)
        .set(auth)
        .expect(200);
      expect(filtered.body).toMatchObject({
        total: 1,
        items: [{ id: subject }],
      });
      await put(1, []).expect(409);
      const query =
        'SELECT g.permission FROM scoped_grants g JOIN organizational_assignments a ON a.id=g.assignment_id WHERE a.user_id=$1 AND g.revoked_at IS NULL';
      expect((await db.query(query, [subject])).rowCount).toBe(0);
      if (role === 'SUPERVISOR') {
        await http()
          .put(path + '/divisions/' + d.id)
          .set(auth)
          .send({ name: 'North', status: 'inactive', reason, version: 1 })
          .expect(409);
        const review = await http()
          .put(route + '/review-grants')
          .set(auth)
          .send({
            version: assigned.version,
            grants: pairs
              .slice(0, 2)
              .map((pair) => ({ ...pair, permission: 'review.details.read' })),
          })
          .expect(200);
        assigned.version = (review.body as { version: number }).version;
      }
      await db.query(
        "INSERT INTO identity_sessions(user_id,role,authorization_version,expires_at) SELECT id,role,authorization_version,now()+interval '5 minutes' FROM users WHERE id=$1",
        [subject],
      );
      if (role === 'SUPERVISOR') {
        await db.query(
          "CREATE FUNCTION fail_scope_log() RETURNS trigger LANGUAGE plpgsql AS $scope$ BEGIN RAISE EXCEPTION 'synthetic rollback' USING ERRCODE='PT503'; END; $scope$; CREATE TRIGGER fail_scope BEFORE INSERT ON identity_changes FOR EACH ROW EXECUTE FUNCTION fail_scope_log()",
        );
        try {
          await put(assigned.version, []).expect(503);
        } finally {
          await db.query(
            'DROP TRIGGER fail_scope ON identity_changes; DROP FUNCTION fail_scope_log()',
          );
        }
        expect((await db.query(query, [subject])).rowCount).toBe(2);
        expect(
          (
            await db.query(
              'SELECT FROM identity_sessions WHERE user_id=$1 AND revoked_at IS NULL',
              [subject],
            )
          ).rowCount,
        ).toBe(1);
      }
      const reduced = await put(assigned.version, [pairs[1]]).expect(200);
      expect((await db.query(query, [subject])).rowCount).toBe(
        role === 'SUPERVISOR' ? 1 : 0,
      );
      expect(
        (
          await db.query(
            'SELECT FROM identity_sessions WHERE user_id=$1 AND revoked_at IS NULL',
            [subject],
          )
        ).rowCount,
      ).toBe(0);
      await put((reduced.body as { version: number }).version, []).expect(200);
      expect((await db.query(query, [subject])).rowCount).toBe(0);
      expect(
        (
          await http()
            .get(members + '/history')
            .set(auth)
            .expect(200)
        ).body,
      ).toMatchObject({ total: 100 });
      const rolePath = route + '/role';
      const current = (await http().get(rolePath).set(auth).expect(200))
        .body as { version: number };
      await http()
        .put(rolePath)
        .set(auth)
        .send({ version: current.version, role: 'ADMINISTRATOR', reason })
        .expect(403);
      await http()
        .put(rolePath)
        .set(auth)
        .send({
          version: current.version,
          role: role === 'SUPERVISOR' ? 'REPORTING_USER' : 'SUPERVISOR',
          reason,
        })
        .expect(200);
      await http()
        .put(route + '/staff')
        .set(auth)
        .send({ employeeId: 'test-' + role, version: 1, reason })
        .expect(200);
    }
    await http()
      .put(path + '/divisions/' + d.id)
      .set(auth)
      .send({ name: 'North', status: 'inactive', reason, version: 1 })
      .expect(503);
  }, 60000);

  it('allocates concurrent catalog codes and reports authoritative totals', async () => {
    const auth = { Authorization: 'Bearer ' + accessToken };
    const common = { reason: 'Concurrent creation', status: 'active' };
    const estates = await Promise.all(
      [1, 2, 3].map((i) =>
        http()
          .post('/api/v1/estates')
          .set(auth)
          .send({ ...common, region: 'Central', name: 'Parallel ' + i })
          .expect(201),
      ),
    );
    const divisions = await Promise.all(
      estates.map((e) =>
        http()
          .post('/api/v1/divisions')
          .set(auth)
          .send({
            ...common,
            name: 'Sibling',
            estateId: (e.body as { id: string }).id,
          })
          .expect(201),
      ),
    );
    for (const rows of [estates, divisions])
      expect(
        new Set(rows.map((r) => (r.body as { code: string }).code)).size,
      ).toBe(3);
    for (const table of ['estates', 'divisions']) {
      const list = await http()
        .get('/api/v1/' + table + '?pageSize=1')
        .set(auth)
        .expect(200);
      expect((list.body as { total: number }).total).toBe(
        (await db.query('SELECT id FROM ' + table)).rowCount,
      );
    }
  });
  it('restricts browser origins, preserves valid correlation IDs and prevents caching', async () => {
    const path = base + '/login';
    const origin = 'http://127.0.0.1:15173';
    const preflight = (o: string) =>
      http()
        .options(path)
        .set('Origin', o)
        .set('Access-Control-Request-Method', 'POST')
        .set('Access-Control-Request-Headers', 'x-correlation-id,content-type');
    await preflight(origin)
      .expect(204)
      .expect('Access-Control-Allow-Origin', origin);
    const denied = await preflight('http://localhost:15173');
    expect(denied.headers['access-control-allow-origin']).toBeUndefined();
    const trace = randomUUID();
    await http()
      .post(path)
      .set('X-Correlation-Id', trace)
      .send({})
      .expect(400)
      .expect('Cache-Control', 'no-store')
      .expect('X-Frame-Options', 'DENY')
      .expect('X-Content-Type-Options', 'nosniff')
      .expect('X-Correlation-Id', trace);
    await http()
      .post(path)
      .set('X-Correlation-Id', 'not-an-id')
      .send({})
      .expect(400)
      .expect('X-Correlation-Id', /^[a-f0-9-]{36}$/);
  });
  it('versions display-only settings and exposes redacted audit projections', async () => {
    const auth = { Authorization: 'Bearer ' + accessToken };
    const settings = '/api/v1/settings';
    const draft = {
      version: 0,
      reason: 'Synthetic settings',
      document: {
        timeZone: 'UTC',
        defaultLanguage: 'en',
        dateFormat: 'YYYY-MM-DD',
      },
    };
    await http()
      .put(settings + '/draft')
      .set(auth)
      .send({ ...draft, document: { ...draft.document, mfa: false } })
      .expect(400);
    await http().get(settings).set(auth).expect(200);
    const saved = await http()
      .put(settings + '/draft')
      .set(auth)
      .send(draft)
      .expect(200);
    await http()
      .put(settings + '/draft')
      .set(auth)
      .send(draft)
      .expect(409);
    await http()
      .post(settings + '/publish')
      .set(auth)
      .send({
        version: 1,
        draftId: (saved.body as { id: string }).id,
        reason: 'Lab',
      })
      .expect(201);
    expect(
      (
        await http()
          .get(settings + '/history')
          .set(auth)
          .expect(200)
      ).body,
    ).toMatchObject({ total: 2 });
    const audit = await http()
      .get('/api/v1/audit-events?event=publish')
      .set(auth)
      .expect(200);
    const items = (audit.body as { items: object[] }).items;
    const fields = [
      'actor',
      'actorType',
      'event',
      'occurredAt',
      'permission',
      'reason',
      'source',
      'target',
      'ticket',
    ];
    expect(Object.keys(items[0]).sort()).toEqual(fields);
    expect(items[0]).toMatchObject({
      source: 'identity',
      actorType: 'account',
    });
    await http()
      .get('/api/v1/audit-events?since=2001-01-01T00:00:00Z')
      .set(auth)
      .expect(400);
    await http().get('/api/v1/roles/ADMINISTRATOR').set(auth).expect(200);
  });
  it('limits operator audit visibility and paginates real synthetic grants and revocations', async () => {
    const path = '/api/v1/audit-events';
    await http().get(path).expect(401);
    await http().get(path).set('Authorization', grantOnly).expect(403);
    const query = (params: Record<string, string | number>) =>
      http()
        .get(path)
        .set('Authorization', 'Bearer ' + accessToken)
        .query({ search: 'test-42', ...params })
        .expect(200);
    const all = (await query({})).body as {
      total: number;
      items: Array<Record<string, string>>;
    };
    expect(all.total).toBe(10);
    const first = all.items[0];
    for (const item of all.items) {
      expect(item).toEqual({
        event: expect.stringMatching(/^capability_(granted|revoked)$/),
        source: 'operator',
        actor: null,
        actorType: 'operator',
        reason: null,
        permission: expect.stringMatching(
          /^identity[.](organization[.]manage|audit[.]read|staff[.]manage|settings[.]manage|roles[.]manage)$/,
        ),
        ticket: 'TEST-42',
        target: expect.stringMatching(/^USR-[0-9]+$/),
        occurredAt: expect.any(String),
      });
    }
    const times = all.items.map((row) => Date.parse(row.occurredAt));
    expect(times).toEqual([...times].sort((a, b) => b - a));
    for (const page of [1, 2]) {
      expect((await query({ page, pageSize: 5 })).body).toEqual({
        total: 10,
        items: all.items.slice((page - 1) * 5, page * 5),
      });
    }
    expect(
      (await query({ event: 'capability_granted', target: first.target })).body,
    ).toMatchObject({ total: 5 });
    expect(
      (await query({ actor: first.target })).body,
    ).toMatchObject({ total: 0 });
    await db.query(
      "INSERT INTO identity_operator_audit(operator_login,action,target_user_id,evidence) SELECT 'hidden_login','capability_granted',(SELECT id FROM users WHERE company_user_id=$1),value FROM unnest($2::text[]) AS value",
      [
        first.target,
        [
          'bad-json',
          ...['TIE-123', 'TIE-456', 'bad ticket'].map((ticket) =>
            JSON.stringify({
              permission: 'identity.audit.read',
              ticket,
              reason: 'untrusted',
              grantId: id,
            }),
          ),
          JSON.stringify({
            permission: 'identity.users.manage',
            ticket: 'TIE-789',
          }),
        ],
      ],
    );
    const tied = (
      await query({ search: 'TIE-', target: first.target })
    ).body as { total: number; items: object[] };
    expect(tied.total).toBe(2);
    for (const page of [1, 2]) {
      expect(
        (
          await query({
            search: 'TIE-',
            target: first.target,
            page,
            pageSize: 1,
          })
        ).body,
      ).toEqual({ total: 2, items: [tied.items[page - 1]] });
    }
    expect(
      (await query({ search: 'operator', target: first.target, event: 'capability_granted' }))
        .body,
    ).toMatchObject({
      total: 8,
      items: expect.arrayContaining([
        expect.objectContaining({ ticket: null, reason: null }),
      ]),
    });
    expect((await query({ search: 'hidden_login' })).body).toMatchObject({
      total: 0,
    });
    expect(
      (await query({ search: 'operator', event: 'administrator_bootstrapped' }))
        .body,
    ).toMatchObject({ total: 0 });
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
    expect(await app.get<MfaStore>(MFA_STORE).currentVersion(id)).toBeUndefined();
    await http()
      .get(base + '/profile')
      .set('Authorization', 'Bearer ' + accessToken)
      .expect(401);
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
  it('keeps reminders uniform and requires independent current session mailbox proofs', async () => {
    const uid = randomUUID(),
      password = 'isolated-user-password',
      email = 'original@example.invalid',
      companyUserId = 'USR-817611';
    const hash = await new Argon2PasswordService().hash(password);
    await db.query(
      "INSERT INTO users(id,company_user_id,full_name,password_hash,role,email) VALUES($1,$2,'Contact Test',$3,'SUPERVISOR',$4)",
      [uid, companyUserId, hash, email],
    );
    expect(contacts.get('mfa_enrolled')).toBe('captured');
    expect(contacts.get('account_activated')).toBe('captured');
    expect(contacts.get('password_changed')).toBe('captured');
    const remind = async (address: string) =>
      http()
        .post(base + '/user-id/forgot')
        .send({ email: address })
        .expect(202);
    expect((await remind('missing@example.invalid')).text).toBe(
      (await remind(email)).text,
    );
    for (let n = 0; n < 50 && !contacts.has('reminder'); n++)
      await new Promise((resolve) => setTimeout(resolve, 10));
    expect(contacts.get('reminder') === companyUserId).toBe(true);
    const login = async () =>
      'Bearer ' +
      (
        (
          await http()
            .post(base + '/login')
            .send({ companyUserId, password })
            .expect(200)
        ).body as { accessToken: string }
      ).accessToken;
    const auth = await login(),
      other = await login();
    const begin = (pw: string, address = 'newcontact@example.invalid') =>
      http()
        .post(base + '/email-change/request')
        .set('Authorization', auth)
        .send({ email: address, password: pw });
    await begin('incorrect').expect(403);
    await begin(password, 'fail@example.invalid').expect(503);
    expect(
      (
        await db.query('SELECT FROM identity_email_changes WHERE user_id=$1', [
          uid,
        ])
      ).rowCount,
    ).toBe(0);
    await begin(password).expect(204);
    const proof = () => ({
      currentProof: contacts.get('current'),
      proposedProof: contacts.get('proposed'),
    });
    const confirm = (data: object, bearer = auth) =>
      http()
        .post(base + '/email-change/confirm')
        .set('Authorization', bearer)
        .send(data);
    const prior = proof();
    await confirm(prior, other).expect(400);
    await confirm({ ...prior, proposedProof: prior.currentProof }).expect(400);
    await db.query(
      'UPDATE identity_email_changes SET expires_at=now() WHERE user_id=$1',
      [uid],
    );
    await confirm(prior).expect(400);
    await begin(password).expect(204);
    await confirm(prior).expect(400);
    await confirm(proof()).expect(204);
    await confirm(proof()).expect(401);
    await http()
      .get(base + '/me')
      .set('Authorization', other)
      .expect(401);
    expect(
      (
        await db.query(
          "SELECT FROM users WHERE id=$1 AND email='newcontact@example.invalid' AND password_hash=$2",
          [uid, hash],
        )
      ).rowCount,
    ).toBe(1);
  });
  if (process.env.IDENTITY_BROWSER_INTEGRATION === '1') {
    it('verifies browser MFA and persists an estate through the real service', async () => {
      const actor = randomUUID();
      const name = 'USR-887766';
      const password = randomBytes(20).toString('hex') + 'Az1!';
      const hash = await new Argon2PasswordService().hash(password);
      const crypto = new MfaCryptoService(app.get(ConfigService));
      const secret = crypto.generateSecret();
      await db.query(
        "INSERT INTO users(id,company_user_id,full_name,password_hash,role,email) VALUES ($1,$2,'Browser Manager',$3,'ADMINISTRATOR','browser@example.invalid')",
        [actor, name, hash],
      );
      await db.query(
        "INSERT INTO account_permissions(user_id,permission) VALUES ($1,'identity.users.manage'),($1,'identity.organization.manage')",
        [actor],
      );
      await db.query(
        'INSERT INTO user_mfa_totp(user_id,encrypted_secret,version) VALUES ($1,$2,1)',
        [actor, crypto.encrypt(secret, 'factor:' + actor + ':1')],
      );
      const api = await app.getUrl();
      const child = spawn(
        process.execPath,
        ['tests/e2e/identity-integrated.mjs'],
        {
          cwd: resolve(process.cwd(), '../frontend'),
          env: {
            PATH: process.env.PATH,
            SystemRoot: process.env.SystemRoot,
            LOCALAPPDATA: process.env.LOCALAPPDATA,
            USERPROFILE: process.env.USERPROFILE,
            TEMP: process.env.TEMP,
            TMP: process.env.TMP,
            NODE_ENV: 'development',
          },
          stdio: ['pipe', 'pipe', 'ignore'],
        },
      );
      try {
        const lines = createInterface({ input: child.stdout });
        let passed = false;
        const done = new Promise<void>((ok, fail) => {
          child.on('error', fail);
          child.on('close', (code) =>
            passed && code === 0
              ? ok()
              : fail(new Error('Browser exited ' + String(code))),
          );
          lines.on('line', (line) => {
            if (line === 'proofs')
              child.stdin.write(
                JSON.stringify({
                  current: contacts.get('current'),
                  proposed: contacts.get('proposed'),
                }) + '\n',
              );
            if (line === 'passed') passed = true;
            if (line === 'challenge')
              void generate({ secret }).then(
                (code) => child.stdin.write(code + '\n'),
                fail,
              );
            if (line.startsWith('failed ')) fail(new Error(line));
          });
        });
        child.stdin.write(JSON.stringify({ api, id: name, password }) + '\n');
        await done;
        expect(
          (
            await db.query(
              "SELECT FROM estates WHERE name='Browser Test Estate'",
            )
          ).rowCount,
        ).toBe(1);
      } finally {
        if (child.exitCode === null) child.kill();
      }
    }, 90000);
  }
});
