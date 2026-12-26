const test = require('node:test');
const assert = require('node:assert/strict');
const { randomBytes } = require('node:crypto');
const { Logger } = require('@nestjs/common');
const {
  SmtpIdentityDelivery,
} = require('../dist/infrastructure/delivery/smtp-identity-delivery');
const policy = require('../scripts/identity-relay-policy.cjs');
Logger.overrideLogger(false);
const from = 'identity@example.invalid';
const to = 'new+employee@example.invalid';
const config = {
  mode: 'account',
  relayKey: randomBytes(32).toString('base64url'),
  local: 'synthetic',
};
const opts = {
  from,
  relayKey: config.relayKey,
  allowedRecipients: null,
  webOrigin: 'http://localhost:5173',
};
const expiry = new Date(Date.now() + 300000);
async function messages(adapter) {
  await adapter.sendActivation('test', to, 'synthetic', expiry, 'USR-123');
  await adapter.sendRecoveryCode('test', to, 'synthetic', expiry);
  await adapter.sendMfaEnrollmentGrant('test', to, 'synthetic', expiry);
  await adapter.sendSecurityNotice('test', to, 'password_changed');
}
void test('private policy rejects unsigned, changed, redirected, stale and replayed messages', async () => {
  const live = policy(config, from);
  assert(!live.accepts('not-an-address'));
  assert.throws(() => policy({ ...config, mode: 'typo' }, from));
  assert.throws(() => policy({ ...config, relayKey: config.local }, from));
  const restricted = policy(
    { mode: 'restricted', local: 'test', allowedRecipients: [from] },
    from,
  );
  assert(!restricted.accepts(to));
  let verified = 0;
  await messages(
    new SmtpIdentityDelivery(opts, {
      sendMail: async ({ raw }) => {
        const changed = Buffer.from(raw);
        changed[changed.length - 5] ^= 1;
        assert(!live.verify(changed, to));
        assert(!live.verify(raw, 'other@example.invalid'));
        assert(!live.verify(raw.subarray(raw.indexOf('\r\n') + 2), to));
        const clock = Date.now;
        try {
          Date.now = () => clock() + 125000;
          assert(!live.verify(raw, to));
        } finally {
          Date.now = clock;
        }
        const clean = live.verify(raw, to);
        assert(clean && !clean.includes('X-Identity-Proof:'));
        assert(!live.verify(raw, to));
        verified++;
        return { accepted: [to], response: '250 accepted' };
      },
    }),
  );
  assert.equal(verified, 4);
});
void test(
  'signed bytes survive authenticated local SMTP and TLS without forwarding',
  { skip: !process.env.ISOLATED_SMTP_DIR },
  async () => {
    const fs = require('node:fs'),
      dir = process.env.ISOLATED_SMTP_DIR;
    const { SMTPServer } = require(dir + '/node_modules/smtp-server');
    const live = policy(config, from);
    let accepted = 0;
    const server = new SMTPServer({
      secure: true,
      key: fs.readFileSync(dir + '/relay.key'),
      cert: fs.readFileSync(dir + '/relay.crt'),
      onAuth(auth, session, done) {
        if (
          !session.secure ||
          auth.username !== 'identity' ||
          auth.password !== config.local
        )
          return done(Error('auth'));
        done(null, { user: 'identity' });
      },
      onData(stream, session, done) {
        const parts = [];
        stream.on('data', (part) => parts.push(part));
        stream.on('end', () => {
          if (
            !session.user ||
            session.envelope.mailFrom.address !== from ||
            session.envelope.rcptTo.length !== 1 ||
            !live.verify(
              Buffer.concat(parts),
              session.envelope.rcptTo[0].address,
            )
          )
            return done(Error('denied'));
          accepted++;
          done(null, 'accepted');
        });
      },
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      await messages(
        new SmtpIdentityDelivery({
          ...opts,
          host: '127.0.0.1',
          port: server.server.address().port,
          secure: true,
          user: 'identity',
          password: config.local,
        }),
      );
      assert.equal(accepted, 4);
    } finally {
      server.close();
    }
  },
);
