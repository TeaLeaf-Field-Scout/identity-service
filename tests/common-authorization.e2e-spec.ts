import express from 'express';
import request from 'supertest';
import { randomUUID } from 'node:crypto';
import { evaluationRouter } from '../src/presentation/controllers/common-authorization';
import {
  CommonAuthorization,
  type Snapshot,
  type Delegation,
} from '../src/application/use-cases/common-authorization';
import type { Caller } from '../src/domain/evaluation';

const path = '/api/v2/internal/authorization/evaluate';
const scope = { estateId: 'EST-A', divisionId: 'DIV-1' };
const other = { estateId: 'EST-B', divisionId: 'DIV-1' };
const permission = 'review.queue.read_scoped';
const body = { permission, scope };
const user = {
  id: randomUUID(),
  sessionId: randomUUID(),
  mobile: false,
  exp: Math.floor(Date.now() / 1000) + 300,
  version: 4,
};
const grant = {
  estateCode: scope.estateId,
  divisionCode: scope.divisionId,
  estateId: randomUUID(),
  divisionId: randomUUID(),
  permission,
  expiresAt: null,
  revokedAt: null,
};
const state: Snapshot = {
  userId: user.id,
  sessionId: user.sessionId,
  companyUserId: 'USR-Example',
  role: 'SUPERVISOR',
  authorizationVersion: 4,
  expiresAt: new Date(Date.now() + 300000),
  factorVersion: null,
  grants: [grant],
};
function fixture(
  options: {
    caller?: Caller | null;
    session?: Delegation | null;
    limited?: boolean;
    current?: () => Promise<Snapshot | null>;
    selected?: (typeof scope)[];
  } = {},
) {
  const app = express();
  app.use(
    evaluationRouter({
      services: {
        authenticate: async () =>
          options.caller === null ? undefined : (options.caller ?? 'Review'),
      },
      delegated: {
        verify: async (token) =>
          token === 'synthetic.test.only'
            ? options.session === null
              ? undefined
              : (options.session ?? user)
            : undefined,
      },
      reserve: async () => !options.limited,
      evaluator: new CommonAuthorization(
        { current: options.current ?? (async () => state) },
        { selected: async () => options.selected ?? [scope, other] },
      ),
    }),
  );
  return (payload: object = body, auth = true) => {
    const req = request(app).post(path);
    if (auth) req.set('Authorization', 'Bearer synthetic.test.only');
    return req.send(payload);
  };
}
it('refuses to construct a test router in production even with synthetic adapters', () => {
  const env = process.env.NODE_ENV;
  try {
    process.env.NODE_ENV = 'production';
    expect(() => fixture()).toThrow('Isolated contract only');
  } finally {
    process.env.NODE_ENV = env;
  }
});
it('rejects invalid service principals', async () => {
  await fixture({ caller: 'unverified' as Caller })().expect(403);
});
it('rejects unavailable workspace state', async () => {
  await fixture({
    selected: [{ estateId: 'EST-A', divisionId: 'invalid' }],
  })().expect(503);
});
it('maps exact authority to public fields only', async () => {
  const result = await fixture()().expect(200);
  expect(result.body).toMatchObject({
    decision: 'ALLOW',
    subject: 'USR-Example',
    permission,
    scopes: [scope],
    authorizationVersion: 4,
  });
  for (const value of [
    user.id,
    user.sessionId,
    grant.estateId,
    grant.divisionId,
  ])
    expect(result.text).not.toContain(value);
  expect(result.headers['cache-control']).toBe('no-store');
});
it('does not trust caller headers or missing service identity', async () => {
  await fixture({ caller: null })()
    .set('X-Service-Identity', 'Review')
    .expect(403);
  await fixture({ caller: 'Cases' })().expect(403);
});
it('denies missing, invalid and expired delegated authentication', async () => {
  await fixture()(body, false).expect(401);
  await fixture()(body, false)
    .set('Authorization', 'Bearer invalid.bad.token')
    .expect(401);
  await fixture({ session: { ...user, exp: 1 } })().expect(401);
});
it('rejects insufficient Administrator assurance and wrong audience', async () => {
  await fixture({
    current: async () => ({
      ...state,
      role: 'ADMINISTRATOR',
      factorVersion: 1,
    }),
  })().expect(401);
  await fixture({ session: { ...user, mobile: true } })().expect(401);
});
it.each([
  'subject',
  'role',
  'version',
  'userId',
  'grants',
  'sessionId',
  'service',
  'workspace',
])('rejects forged %s', async (field) => {
  await fixture()({ ...body, [field]: 'injected' }).expect(400);
});
it('rejects unbounded and ambiguous scopes', async () => {
  for (const value of [
    { permission },
    { permission, scope: { estateId: 'EST-A' } },
    { permission, scopes: [] },
    { permission, scopes: [scope, scope] },
    { ...body, scopes: [scope] },
    { permission, scope: { ...scope, divisionId: grant.divisionId } },
    { permission, scopes: Array(17).fill(scope) },
    { permission, scope: { ...scope, estateId: 'EST-' + 'a'.repeat(8500) } },
  ])
    await fixture()(value).expect(400);
});
it.each([
  'review.queue.read',
  'review.details.read_scoped',
  'review.history.read',
  'review.history.read_scoped',
  'identity.users.manage',
  'review.unknown.read',
  'capture.observation.submit',
  'analytics.report.read_scoped',
  'analytics.estate.export_scoped',
  'cases.assigned.read_scoped',
])('forbids unsupported action %s', async (key) => {
  await fixture()({ permission: key, scope }).expect(403);
});
it.each(['Cases', 'Analytics', 'Capture'] as const)(
  'denies %s before loading a delegated Review subject',
  async (caller) => {
    const current = jest.fn(async () => state);
    await fixture({ caller, current })().expect(403);
    expect(current).not.toHaveBeenCalled();
  },
);

it('refuses inactive operations even in their own namespace', async () => {
  await fixture({ caller: 'Capture' })({
    permission: 'capture.observation.submit',
    scope,
  }).expect(403);
  await fixture({ caller: 'Analytics' })({
    permission: 'analytics.estate.export_scoped',
    scope,
  }).expect(403);
});
it('requires explicit authority and returns no denied resource information', async () => {
  for (const changes of [{ role: 'REPORTING_USER' as const }, { grants: [] }]) {
    const result = await fixture({
      current: async () => ({ ...state, ...changes }),
    })().expect(200);
    expect(result.body).toMatchObject({ decision: 'DENY', scopes: [] });
    expect(result.text).not.toContain(scope.estateId);
    expect(result.text).not.toContain('USR-Example');
  }
});
it('limits collections to effective exact pairs and selected workspaces', async () => {
  const query = { permission, scopes: [scope, other] };
  const result = await fixture()(query).expect(200);
  expect(result.body).toMatchObject({ decision: 'ALLOW', scopes: [scope] });
  expect(
    (await fixture({ selected: [other] })(query).expect(200)).body,
  ).toMatchObject({ decision: 'DENY', scopes: [] });
});
it('supports independent Details only for an exact request', async () => {
  const details = 'review.details.read';
  const send = fixture({
    current: async () => ({
      ...state,
      grants: [{ ...grant, permission: details }],
    }),
  });
  expect(
    (await send({ permission: details, scope }).expect(200)).body,
  ).toMatchObject({ decision: 'ALLOW' });
  await send({ permission: details, scopes: [scope] }).expect(403);
});
it('distinguishes invalid session and stale version from authority denial', async () => {
  await fixture({ current: async () => null })().expect(401);
  await fixture({
    current: async () => ({ ...state, authorizationVersion: 5 }),
  })().expect(401);
});
it('fails closed on malformed, unrelated or ambiguous repository results', async () => {
  for (const changes of [
    { companyUserId: user.id },
    { authorizationVersion: 0 },
    { sessionId: randomUUID() },
    { grants: [grant, grant] },
    { grants: [{ ...grant, estateCode: 'EST-C' }] },
    { grants: [{ ...grant, permission: 'review.details.read' }] },
  ]) {
    await fixture({ current: async () => ({ ...state, ...changes }) })().expect(
      503,
    );
  }
});
it('never falls back to previous success during database outages', async () => {
  let up = true;
  const send = fixture({
    current: async () => {
      if (!up) throw Error(user.id);
      return state;
    },
  });
  await send().expect(200);
  up = false;
  const result = await send().expect(503);
  expect(result.body).toMatchObject({
    error: { code: 'UNAVAILABLE', correlationId: expect.any(String) },
  });
  expect(result.text).not.toContain(user.id);
});
it('limits requests and maps dependency timeouts', async () => {
  await fixture({ limited: true })().expect('Retry-After', '5').expect(429);
  await fixture({ current: () => new Promise(() => {}) })().expect(503);
});
