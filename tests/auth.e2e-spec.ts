import {
  SESSION_STORE,
  type SessionKey,
} from '../src/application/ports/session.port';
import { readFileSync, writeFileSync } from 'node:fs';
import { SwaggerModule, DocumentBuilder } from '@nestjs/swagger';
import { MFA_STORE, type MfaStore } from '../src/application/ports/mfa.port';
import { ACCESS, type Principal } from '../src/application/ports/access.port';
import { LOGIN_PROTECTION } from '../src/application/ports/login-protection.port';
import type { INestApplication } from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import { Test } from '@nestjs/testing';
import request from 'supertest';
import type { App } from 'supertest/types';
import { AppModule } from '../src/app.module';
import type { User } from '../src/domain/entities/user.entity';
import { USER_REPOSITORY } from '../src/domain/repositories/user.repository';
import {
  DATABASE,
  DATABASE_POOL,
} from '../src/infrastructure/database/database.provider';
import { Argon2PasswordService } from '../src/infrastructure/security/argon2-password.service';

const loginPath = '/api/v1/auth/login';
const mePath = '/api/v1/auth/me';
const credentials = {
  companyUserId: 'Research-17',
  password: '  example dev password  ',
};
const user = {
  id: '00000000-0000-4000-8000-000000000001',
  companyUserId: credentials.companyUserId,
  fullName: 'Example user',
  role: 'SUPERVISOR' as const,
};

describe('Authentication HTTP endpoints', () => {
  let app: INestApplication<App>;
  let account: User;
  const findByCompanyUserId = jest.fn<Promise<User | undefined>, [string]>();
  const findById = jest.fn<Promise<User | undefined>, [string]>();
  const jwt = new JwtService();
  const login = () => request(app.getHttpServer()).post(loginPath);
  const me = () => request(app.getHttpServer()).get(mePath);
  const sign = (
    overrides: {
      expiresIn?: number;
      issuer?: string;
      audience?: string;
      secret?: Buffer;
    } = {},
  ) =>
    jwt.sign(
      {},
      {
        subject: user.id,
        expiresIn: 60,
        issuer: process.env.JWT_ISSUER,
        audience: process.env.JWT_AUDIENCE,
        secret: Buffer.from(process.env.JWT_SECRET ?? '', 'base64url'),
        algorithm: 'HS256',
        ...overrides,
      },
    );

  beforeAll(async () => {
    account = {
      ...user,
      isActive: true,
      authorizationVersion: 1,
      passwordHash: await new Argon2PasswordService().hash(
        credentials.password,
      ),
    };
  });

  beforeEach(async () => {
    findByCompanyUserId.mockReset().mockResolvedValue(account);
    findById.mockReset().mockResolvedValue(account);
    const ids = new Set<string>();
    const module = await Test.createTestingModule({ imports: [AppModule] })
      .overrideProvider(DATABASE_POOL)
      .useValue({ end: jest.fn().mockResolvedValue(undefined) })
      .overrideProvider(ACCESS)
      .useValue({
        context: (principal: Principal) =>
          Promise.resolve({
            ...principal,
            role: user.role,
            authorizationVersion: 1,
            expiresAt: new Date(Date.now() + 60000),
            permissions: [],
            grants: [],
          }),
      })
      .overrideProvider(DATABASE)
      .useValue({
        transaction: (run: (tx: object) => Promise<unknown>) => {
          const chain = {
            from: jest.fn().mockReturnThis(),
            innerJoin: jest.fn().mockReturnThis(),
            where: jest.fn().mockReturnThis(),
            orderBy: () => [],
          };
          const { companyUserId, fullName, role } = user;
          return run({
            select: () => ({
              from: () => ({
                innerJoin: () => ({
                  where: () => [{ companyUserId, fullName, role, email: null }],
                }),
              }),
            }),
            selectDistinct: () => chain,
          });
        },
      })
      .overrideProvider(LOGIN_PROTECTION)
      .useValue({ reserve: async () => true, record: jest.fn() })
      .overrideProvider(SESSION_STORE)
      .useValue({
        create: ({ id }: SessionKey) => ids.add(id),
        active: ({ id }: SessionKey) => ids.has(id),
        list: async () => Array.from(ids, (id) => ({ id })),
        revoke: async (_owner: string, id?: string) =>
          id ? ids.delete(id) : ids.clear(),
      })
      .overrideProvider(USER_REPOSITORY)
      .useValue({ findByCompanyUserId, findById })
      .compile();
    app = module.createNestApplication();
    await app.init();
  });

  afterEach(async () => {
    await app.close();
  });

  it('preserves the v1 wire snapshot and keeps the v2 evaluator disabled', async () => {
    const spec = SwaggerModule.createDocument(
      app,
      new DocumentBuilder()
        .setTitle('TeaLeaf Field Scout Identity')
        .setVersion('1')
        .addBearerAuth()
        .build(),
    );
    await request(app.getHttpServer()).get('/.well-known/jwks.json').expect(404);
    const baseline: unknown = JSON.parse(readFileSync('identity.openapi.json', 'utf8'));
    expect(JSON.parse(JSON.stringify(spec))).toEqual(baseline);
    await request(app.getHttpServer())
      .post('/api/v2/internal/authorization/evaluate')
      .send({})
      .expect(404);
  });

  it('documents sessions and health in OpenAPI', () => {
    const spec = SwaggerModule.createDocument(
      app,
      new DocumentBuilder()
        .setTitle('TeaLeaf Field Scout Identity')
        .setVersion('1')
        .addBearerAuth()
        .build(),
    );
    expect(
      spec.paths['/api/v1/auth/sessions/{sessionId}']?.delete?.security,
    ).toEqual([{ bearer: [] }]);
    if (process.env.EXPORT_IDENTITY_SPEC === '1')
      writeFileSync(
        'identity.openapi.json',
        JSON.stringify(spec, null, 2) + '\n',
      );
    expect(
      spec.paths['/api/v1/internal/authorization/evaluate']?.post?.responses[
        '200'
      ],
    ).toBeDefined();
    expect(spec.paths['/api/v1/health']?.get).toBeDefined();
    expect(
      spec.paths['/api/v1/auth/login']?.post?.responses['200'],
    ).toBeDefined();
  });
  it('revokes only the requested session', async () => {
    const token = async () =>
      'Bearer ' +
      (
        (await login().send(credentials).expect(200)).body as {
          accessToken: string;
        }
      ).accessToken;
    const one = await token();
    const two = await token();
    const path = '/api/v1/auth/sessions';
    const response = await request(app.getHttpServer())
      .get(path)
      .set('Authorization', one)
      .expect(200);
    const [first] = response.body as { id: string }[];
    await request(app.getHttpServer())
      .delete(path + '/' + first.id)
      .set('Authorization', two)
      .expect(204);
    await me().set('Authorization', one).expect(401);
    for (const path of ['profile', 'security-alerts', 'login-history', 'sessions']) {
      await request(app.getHttpServer())
        .get('/api/v1/auth/' + path)
        .set('Authorization', one)
        .expect(401);
    }
    await me().set('Authorization', two).expect(200);
  });
  it('logs in and returns only the allowed profile fields on both endpoints', async () => {
    let accessToken = '';
    await login()
      .send(credentials)
      .expect(200)
      .expect((response) => {
        const payload = response.body as { accessToken: string };
        accessToken = payload.accessToken;
        expect(payload).toEqual({
          accessToken: expect.any(String),
          tokenType: 'Bearer',
          expiresIn: 60,
          user,
        });
      });
    await me().set('Authorization', `Bearer ${accessToken}`).expect(200, user);
    const profile = () => request(app.getHttpServer()).get('/api/v1/auth/profile');
    await profile().expect(401);
    const factor = jest.spyOn(app.get<MfaStore>(MFA_STORE), 'currentVersion');
    for (const version of [undefined, 4, undefined]) {
      factor.mockResolvedValueOnce(version);
      const response = await profile()
        .query({ userId: 'another-account' })
        .set('Authorization', 'Bearer ' + accessToken)
        .expect(200);
      expect(factor).toHaveBeenLastCalledWith(user.id);
      expect(response.body).toEqual({
        companyUserId: user.companyUserId,
        fullName: user.fullName,
        role: user.role,
        email: null,
        mfaEnrolled: version !== undefined,
        permissions: [],
        scopes: [],
      });
    }
    findById.mockRejectedValueOnce(new Error('private database error'));
    await me().set('Authorization', `Bearer ${accessToken}`).expect(503);
    expect(findById).toHaveBeenCalledWith(user.id);
  });

  it.each(['logout', 'logout-all'])(
    'invalidates access after %s',
    async (action) => {
      const response = await login().send(credentials).expect(200);
      const auth =
        'Bearer ' + (response.body as { accessToken: string }).accessToken;
      await request(app.getHttpServer())
        .post('/api/v1/auth/' + action)
        .set('Authorization', auth)
        .expect(204);
      await me().set('Authorization', auth).expect(401);
    },
  );
  it('separates application audiences', async () => {
    await login()
      .send({ ...credentials, application: 'mobile' })
      .expect(401);
    findByCompanyUserId.mockResolvedValue({ ...account, role: 'FIELD_WORKER' });
    findById.mockResolvedValue({ ...account, role: 'FIELD_WORKER' });
    const response = await login()
      .send({ ...credentials, application: 'mobile' })
      .expect(200);
    const token = (response.body as { accessToken: string }).accessToken;
    expect(jwt.decode<{ aud: string }>(token).aud).toBe(
      process.env.JWT_AUDIENCE + '-mobile',
    );
    await me()
      .set('Authorization', 'Bearer ' + token)
      .expect(200);
  });
  it('requires a mobile request for Field Workers', async () => {
    findByCompanyUserId.mockResolvedValue({ ...account, role: 'FIELD_WORKER' });
    await login().send(credentials).expect(401);
  });
  it('fails closed without delivery and rejects short replacement passwords', async () => {
    await request(app.getHttpServer())
      .post('/api/v1/auth/password/forgot')
      .send({ companyUserId: credentials.companyUserId })
      .expect(503);
    await request(app.getHttpServer())
      .post('/api/v1/auth/password/reset')
      .send({ resetToken: 'a'.repeat(43), newPassword: 'short' })
      .expect(400);
  });
  it('blocks a legacy password-only token before loading a profile', async () => {
    await me()
      .set('Authorization', 'Bearer ' + sign())
      .expect(401);
    expect(findById).not.toHaveBeenCalled();
  });
  it('rejects invalid and unexpected fields', async () => {
    await login()
      .send({ ...credentials, unexpected: true })
      .expect(400);
    await login()
      .send({ ...credentials, companyUserId: 'a'.repeat(65) })
      .expect(400);
    expect(findByCompanyUserId).not.toHaveBeenCalled();
  });

  it('returns the same 401 for an incorrect password and an unknown ID', async () => {
    const body = { statusCode: 401, message: 'Invalid credentials' };
    await login()
      .send({ ...credentials, password: 'incorrect' })
      .expect(401, body);
    findByCompanyUserId.mockResolvedValueOnce(undefined);
    await login().send(credentials).expect(401, body);
  });

  it('maps a database failure to a sanitized 503', async () => {
    findByCompanyUserId.mockRejectedValueOnce(
      new Error('private server detail'),
    );
    await login()
      .send(credentials)
      .expect(503)
      .expect((response) => {
        expect(response.text).not.toContain('private server detail');
      });
  });

  it('rate limits only the login route', async () => {
    await login().send({}).expect(400);
    await login().send({}).expect(400);
    await login().send(credentials).expect(429);
    await me().expect(401);
  });

  it('rejects missing, expired, wrong-signature, wrong-issuer, and wrong-audience tokens', async () => {
    await me().expect(401);
    for (const token of [
      sign({ expiresIn: -1 }),
      sign({ secret: Buffer.alloc(32, 1) }),
      sign({ issuer: 'different' }),
      sign({ audience: 'different' }),
    ]) {
      await me().set('Authorization', `Bearer ${token}`).expect(401);
    }
    expect(findById).not.toHaveBeenCalled();
  });

  it('rejects a valid token when the account is disabled or missing', async () => {
    findById
      .mockResolvedValueOnce({ ...account, isActive: false })
      .mockResolvedValueOnce(undefined);
    const result = await login().send(credentials).expect(200);
    const auth =
      'Bearer ' + (result.body as { accessToken: string }).accessToken;
    await me().set('Authorization', auth).expect(401);
    await me().set('Authorization', auth).expect(401);
  });
});
