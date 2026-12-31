const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const { JwtService } = require('@nestjs/jwt');
void test('central issuer and private authority use the same public key and enforce RS256', async (t) => {
  const keys = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const pem = keys.publicKey.export({ format: 'pem', type: 'spki' });
  const priv = keys.privateKey.export({ format: 'pem', type: 'pkcs8' });
  const kid = crypto.createHash('sha256').update(pem).digest('hex');
  process.env.CENTRAL_SERVICE = 'identity';
  process.env.CENTRAL_KID = kid;
  const read = fs.readFileSync;
  t.mock.method(fs, 'readFileSync', (p, ...a) =>
    p === '/run/sign.pem'
      ? Buffer.from(priv)
      : p === '/run/verify.pem'
        ? Buffer.from(pem)
        : read(p, ...a),
  );
  const {
    JwtTokenService,
  } = require('../dist/infrastructure/security/jwt-token.service');
  const jwt = new JwtService();
  const cfg = {
    issuer: 'test-identity',
    audience: 'test-web',
    expiresIn: 3600,
    secret: crypto.randomBytes(32),
  };
  const sessions = [];
  const issuer = new JwtTokenService(jwt, cfg, {
    active: async (key) =>
      sessions.some(
        ([row]) =>
          row.id === key.id &&
          row.userId === key.userId &&
          row.version === key.version,
      ),
    create: async (...args) => {
      sessions.push(args);
    },
  });
  const id = crypto.randomUUID();
  const { accessToken } = await issuer.issue(id, 'SUPERVISOR', 1);
  const { payload, header } = jwt.decode(accessToken, { complete: true });
  assert.equal(header.alg, 'RS256');
  assert.equal(header.kid, kid);
  assert.equal(payload.sub, id);
  assert.equal(payload.exp - payload.iat, 3600);
  assert.equal(sessions[0][2].getTime(), payload.exp * 1000);
  assert.equal((await issuer.verify(accessToken)).id, id);
  for (const changes of [
    { aud: 'other' },
    { iss: 'other' },
    { iat: payload.iat - 4000, exp: payload.exp - 4000 },
  ]) {
    assert.equal(
      await issuer.verify(
        jwt.sign(
          { ...payload, ...changes },
          { secret: priv, algorithm: 'RS256', keyid: kid },
        ),
      ),
      undefined,
    );
  }
  for (const options of [
    { secret: priv, algorithm: 'RS256' },
    { secret: priv, algorithm: 'RS256', keyid: 'other' },
    { secret: cfg.secret, algorithm: 'HS256', keyid: kid },
  ]) {
    assert.equal(await issuer.verify(jwt.sign(payload, options)), undefined);
  }
  sessions.length = 0;
  assert.equal(await issuer.verify(accessToken), undefined);
  let endpoint, listener;
  t.mock.method(require('node:https'), 'createServer', (opts) => {
    assert.equal(opts.requestCert, true);
    assert.equal(opts.rejectUnauthorized, true);
    return {
      once() {
        return this;
      },
      listen(port, host, ready) {
        listener = port;
        ready();
      },
    };
  });
  const mockRead = fs.readFileSync;
  t.mock.method(fs, 'readFileSync', (p, ...a) =>
    String(p).startsWith('/run/') ? pem : mockRead(p, ...a),
  );
  await require('../authority.cjs').install({
    get() {
      return {};
    },
    getHttpAdapter() {
      return {
        get(path, fn) {
          if (path === '/.well-known/jwks.json') endpoint = fn;
        },
      };
    },
  });
  assert.equal(listener, 3443);
  const {
    keys: [jwk],
  } = endpoint(null, { json: (x) => x });
  assert.equal(jwk.kid, kid);
  assert.equal(jwk.d, undefined);
  assert.equal(jwk.n, keys.publicKey.export({ format: 'jwk' }).n);
});
