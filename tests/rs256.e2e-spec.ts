import { generateKeyPairSync, sign, createHmac } from 'node:crypto';
import express from 'express';
import request from 'supertest';
import {
  VerificationKeys,
  signer,
  verifier,
  jwksRouter,
  type Session,
} from '../integration/rs256';
const pair = () => generateKeyPairSync('rsa', { modulusLength: 2048 });
const a = pair(),
  b = pair();
const p = { issuer: 'identity.test', web: 'web.test', mobile: 'mobile.test' };
const worker: Session = {
  sub: 'USR-example',
  sessionRef: 'ses_' + 'x'.repeat(32),
  version: 1,
  role: 'FIELD_WORKER',
};
const path = '/.well-known/jwks.json';
let keys: VerificationKeys,
  issue: ReturnType<typeof signer>,
  check: ReturnType<typeof verifier>,
  token: string,
  state: Session | null;
beforeEach(() => {
  state = { ...worker };
  keys = new VerificationKeys();
  keys.introduce('a', a.publicKey);
  keys.activate('a', 0);
  issue = signer(keys, 'a', a.privateKey, p);
  check = verifier(keys, p, 'mobile', async () => state);
  token = issue(worker);
});
afterEach(() => {
  jest.useRealTimers();
});
function altered(patch: object, header: object = {}) {
  const [h, c] = token
    .split('.', 2)
    .map(
      (x) =>
        JSON.parse(Buffer.from(x, 'base64url').toString()) as Record<
          string,
          unknown
        >,
    );
  const input = [
    { ...h, ...header },
    { ...c, ...patch },
  ]
    .map((x) => Buffer.from(JSON.stringify(x)).toString('base64url'))
    .join('.');
  return (
    input +
    '.' +
    sign('sha256', Buffer.from(input), a.privateKey).toString('base64url')
  );
}
it('validates mobile and separates web', async () => {
  expect(await check(token)).toMatchObject({ sub: worker.sub });
  expect(
    await verifier(keys, p, 'web', async () => state)(token),
  ).toBeUndefined();
});
it.each([
  { iss: 'wrong' },
  { aud: p.web },
  { aud: [p.mobile] },
  { sub: 'private' },
  { exp: 1 },
  { iat: 4e9 },
  { exp: 4e9 },
  { version: 0 },
  { amr: ['otp'] },
  { sessionRef: 'bad' },
  { extra: true },
])('rejects claim mutation %#', async (patch) => {
  expect(await check(altered(patch))).toBeUndefined();
});
it.each([
  { kid: 'unknown' },
  { kid: null },
  { alg: 'none' },
  { alg: 'HS256' },
  { jku: 'untrusted' },
])('rejects header mutation %#', async (patch) => {
  expect(await check(altered({}, patch))).toBeUndefined();
});
it('rejects public-key HMAC, missing and corrupt signatures', async () => {
  const input = altered({}, { alg: 'HS256' }).split('.').slice(0, 2).join('.');
  const forged = createHmac(
    'sha256',
    a.publicKey.export({ type: 'spki', format: 'pem' }),
  )
    .update(input)
    .digest('base64url');
  for (const t of [
    input + '.' + forged,
    input + '.',
    'bad',
    token + '.',
    token.split('.').slice(0, 2).join('.') + '.AA',
  ])
    expect(await check(t)).toBeUndefined();
});
it('checks administrator factor state and assurance', async () => {
  state = { ...worker, role: 'ADMINISTRATOR', mfaVersion: 2 };
  const web = verifier(keys, p, 'web', async () => state);
  token = issue(state);
  expect(await web(token)).toBeDefined();
  expect(await web(altered({ amr: ['pwd'] }))).toBeUndefined();
  state.mfaVersion = 3;
  expect(await web(token)).toBeUndefined();
  expect(() => issue({ ...worker, role: 'ADMINISTRATOR' })).toThrow();
});
it('checks session and authority on every verification', async () => {
  state = { ...worker, version: 2 };
  expect(await check(token)).toBeUndefined();
  state = null;
  expect(await check(token)).toBeUndefined();
  expect(
    await verifier(keys, p, 'mobile', async () => {
      throw Error();
    })(token),
  ).toBeUndefined();
});
it('publishes only public RSA material', async () => {
  keys.introduce('b', b.publicKey);
  const res = await request(express().use(jwksRouter(keys)))
    .get(path)
    .expect(200);
  expect(res.body).toEqual({
    keys: [a, b].map(({ publicKey }, i) => ({
      ...publicKey.export({ format: 'jwk' }),
      kid: i ? 'b' : 'a',
      alg: 'RS256',
      use: 'sig',
    })),
  });
});
it('rejects ambiguous, mismatched and invalid configurations', () => {
  expect(() => keys.introduce('a', b.publicKey)).toThrow();
  expect(() => keys.introduce('b', a.publicKey)).toThrow();
  expect(() => keys.introduce('c', b.privateKey)).toThrow();
  expect(() => signer(keys, 'a', b.privateKey, p)).toThrow();
  expect(() => keys.activate('missing', 0)).toThrow();
  expect(() =>
    verifier(keys, { ...p, web: p.mobile }, 'mobile', async () => state),
  ).toThrow();
});
it('fails closed without an active key', async () => {
  const empty = new VerificationKeys();
  await request(express().use(jwksRouter(empty)))
    .get(path)
    .expect(503);
  expect(() => signer(empty, 'a', a.privateKey, p)).toThrow();
});
it('rotates across concurrent lookups and expires overlap', async () => {
  jest.useFakeTimers();
  keys.introduce('b', b.publicKey);
  expect(() => signer(keys, 'b', b.privateKey, p)).toThrow();
  const pending = Array.from({ length: 20 }, () => check(token));
  keys.activate('b', 30);
  expect((await Promise.all(pending)).every(Boolean)).toBe(true);
  expect(() => issue(worker)).toThrow();
  const next = signer(keys, 'b', b.privateKey, p)(worker);
  expect(await check(token)).toBeDefined();
  expect(keys.jwks().keys).toHaveLength(2);
  jest.advanceTimersByTime(30000);
  expect(await check(token)).toBeUndefined();
  expect(await check(next)).toBeDefined();
  expect(keys.jwks().keys).toHaveLength(1);
  expect(() => keys.activate('a', 30)).toThrow();
});
it('revokes during an outstanding session lookup', async () => {
  const pending = check(token);
  keys.revoke('a');
  expect(await pending).toBeUndefined();
  expect(() => issue(worker)).toThrow();
  expect(() => keys.jwks()).toThrow();
  keys.introduce('b', b.publicKey);
  keys.activate('b', 0);
  expect(await check(token)).toBeUndefined();
});
it('measures in-memory verification with synthetic session state', async () => {
  const times: number[] = [];
  for (let i = 0; i < 210; i++) {
    const start = performance.now();
    const ok = await check(token);
    if (i >= 10) times.push(performance.now() - start);
    expect(ok).toBeDefined();
  }
  times.sort((x, y) => x - y);
  console.info('RS256 ms p50/p95/p99', times[99], times[189], times[197]);
});
