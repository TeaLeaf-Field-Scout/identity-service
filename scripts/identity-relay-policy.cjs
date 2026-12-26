'use strict';
const { createHmac, timingSafeEqual } = require('node:crypto');
const subjects = new Set([
  'Activate your TeaLeaf Field Scout account',
  'Your TeaLeaf Field Scout password recovery code',
  'Administrator MFA enrollment authorization',
  'TeaLeaf Field Scout account security update',
]);

// The SMTP login is independent from the private proof on each complete message.
module.exports = function createPolicy(config, sender) {
  const account = config.mode === 'account';
  const allowed = config.allowedRecipients;
  const address = (value) =>
    typeof value === 'string' &&
    value.length <= 255 &&
    /^[^\s<>@]+@[^\s<>@]+\.[^\s<>@]+$/u.test(value);
  if (
    !address(sender) ||
    !config.local ||
    (account
      ? !/^[\w-]{43}$/.test(config.relayKey || '') ||
        Buffer.from(config.relayKey, 'base64url').toString('base64url') !==
          config.relayKey ||
        new Set(config.relayKey).size < 16 ||
        config.relayKey === config.local ||
        allowed !== undefined
      : config.mode !== 'restricted' ||
        !Array.isArray(allowed) ||
        !allowed.length ||
        new Set(allowed).size !== allowed.length ||
        !allowed.every(address))
  ) {
    throw new Error('Invalid private relay policy');
  }
  const accepts = (recipient) =>
    address(recipient) && (account || allowed.includes(recipient));
  const seen = new Map();
  let windowStart = 0,
    count = 0;
  function verify(input, recipient) {
    if (!accepts(recipient) || !Buffer.isBuffer(input) || input.length > 262144)
      return;
    const now = Date.now();
    let raw = input;
    let signature;
    if (account) {
      const match = /^X-Identity-Proof: (\d{13})\.([\w-]{43})\r\n/.exec(
        input.subarray(0, 110).toString('latin1'),
      );
      if (!match || Math.abs(now - Number(match[1])) > 120000) return;
      raw = input.subarray(match[0].length);
      const expected = createHmac(
        'sha256',
        Buffer.from(config.relayKey, 'base64url'),
      )
        .update(JSON.stringify(['identity-v1', match[1], sender, recipient]))
        .update(raw)
        .digest('base64url');
      signature = match[2];
      if (!timingSafeEqual(Buffer.from(signature), Buffer.from(expected)))
        return;
      for (const [id, until] of seen) if (until < now) seen.delete(id);
      if (seen.has(signature)) return;
    }
    const boundary = raw.indexOf('\r\n\r\n');
    if (boundary < 0) return;
    const headers = raw
      .subarray(0, boundary)
      .toString('utf8')
      .replace(/\r\n[ \t]+/g, ' ');
    if (/^(cc|bcc|resent-.*|reply-to|x-identity-proof)\s*:/im.test(headers))
      return;
    const fields = headers.split('\r\n');
    const one = (key) => {
      const matches = fields.filter((line) =>
        line.toLowerCase().startsWith(key + ':'),
      );
      return matches.length === 1
        ? matches[0].slice(key.length + 1).trim()
        : '';
    };
    if (
      one('from').toLowerCase() !== sender ||
      one('to').toLowerCase() !== recipient ||
      !subjects.has(one('subject')) ||
      !/^<[a-f0-9-]{36}@[^>]+>$/.test(one('message-id'))
    )
      return;
    if (now - windowStart >= 60000) {
      windowStart = now;
      count = 0;
    }
    if (++count > 120) return;
    if (signature) seen.set(signature, now + 240000);
    return raw;
  }
  return { accepts, verify };
};
