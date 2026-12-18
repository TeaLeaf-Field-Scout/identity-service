import {
  type KeyObject,
  createPublicKey,
  randomBytes,
  sign,
  verify,
  constants,
} from 'node:crypto';
import { Router } from 'express';

function requireValid(ok: unknown): asserts ok {
  if (!ok) throw new Error('Invalid signing profile');
}
function isolated() {
  requireValid(process.env.NODE_ENV === 'test');
}
function rsa(key: KeyObject, type: 'private' | 'public') {
  requireValid(
    key.type === type &&
      key.asymmetricKeyType === 'rsa' &&
      (key.asymmetricKeyDetails?.modulusLength ?? 0) >= 2048 &&
      key.asymmetricKeyDetails?.publicExponent === 65537n,
  );
}
function encode(value: unknown) {
  return Buffer.from(JSON.stringify(value)).toString('base64url');
}
function decode(segment: string) {
  const result: unknown = JSON.parse(
    Buffer.from(segment, 'base64url').toString('utf8'),
  );
  requireValid(
    result &&
      typeof result === 'object' &&
      !Array.isArray(result) &&
      encode(result) === segment,
  );
  return result as Record<string, unknown>;
}
export type Session = {
  sub: string;
  sessionRef: string;
  version: number;
  role:
    | 'FIELD_WORKER'
    | 'ADMINISTRATOR'
    | 'SUPERVISOR'
    | 'DISEASE_EXPERT'
    | 'REPORTING_USER';
  mfaVersion?: number;
};
export type Profile = { issuer: string; web: string; mobile: string };
function positive(n: unknown) {
  return Number.isSafeInteger(n) && Number(n) > 0;
}
function audience(s: Session, p: Profile) {
  requireValid(
    /^USR-[^\s\p{Cc}\p{Cs}]+$/u.test(s.sub) &&
      typeof s.sub === 'string' &&
      typeof s.sessionRef === 'string' &&
      /^ses_[\w-]{32}$/.test(s.sessionRef) &&
      positive(s.version),
  );
  requireValid(
    [
      'FIELD_WORKER',
      'ADMINISTRATOR',
      'SUPERVISOR',
      'DISEASE_EXPERT',
      'REPORTING_USER',
    ].includes(s.role),
  );
  requireValid(
    s.role === 'ADMINISTRATOR'
      ? positive(s.mfaVersion)
      : s.mfaVersion === undefined,
  );
  return s.role === 'FIELD_WORKER' ? p.mobile : p.web;
}
type Entry = { key: KeyObject; until: number };
const now = () => Math.floor(Date.now() / 1000);
export class VerificationKeys {
  readonly #keys = new Map<string, Entry>();
  readonly #seen = new Set<string>();
  #active?: string;
  constructor() {
    isolated();
  }
  introduce(kid: string, key: KeyObject) {
    isolated();
    rsa(key, 'public');
    const { n } = key.export({ format: 'jwk' });
    requireValid(
      typeof kid === 'string' &&
        /^[\w-]{1,100}$/.test(kid) &&
        !this.#keys.has(kid) &&
        n &&
        !this.#seen.has(n),
    );
    this.#seen.add(n);
    this.#keys.set(kid, { key, until: Infinity });
  }
  activate(kid: string, overlapSeconds: number) {
    isolated();
    const next = this.#keys.get(kid);
    requireValid(
      next?.until === Infinity &&
        kid !== this.#active &&
        Number.isSafeInteger(overlapSeconds) &&
        overlapSeconds >= 0 &&
        overlapSeconds <= 86400,
    );
    const old = this.#active && this.#keys.get(this.#active);
    if (old) old.until = now() + overlapSeconds;
    this.#active = kid;
  }
  revoke(kid: string) {
    isolated();
    const entry = this.#keys.get(kid);
    requireValid(entry);
    entry.until = 0;
    if (this.#active === kid) this.#active = undefined;
  }
  lookup(kid: string) {
    isolated();
    const item = this.#keys.get(kid);
    requireValid(
      this.#active &&
        item &&
        item.until > now() &&
        (kid === this.#active || item.until !== Infinity),
    );
    return item.key;
  }
  signing(kid: string) {
    requireValid(kid === this.#active);
    return this.lookup(kid);
  }
  jwks() {
    isolated();
    requireValid(this.#active);
    return {
      keys: Array.from(this.#keys)
        .filter(([, v]) => v.until > now())
        .map(([kid, { key }]) => {
          const { n, e } = key.export({ format: 'jwk' });
          requireValid(n && e);
          return { kty: 'RSA', alg: 'RS256', use: 'sig', kid, n, e };
        }),
    };
  }
}
function profile(p: Profile) {
  isolated();
  requireValid(
    [p.issuer, p.web, p.mobile].every(
      (v) => typeof v === 'string' && /^\S+$/.test(v),
    ) && p.web !== p.mobile,
  );
  return Object.freeze({ ...p });
}
export function signer(
  keys: VerificationKeys,
  kid: string,
  privateKey: KeyObject,
  config: Profile,
) {
  const p = profile(config);
  rsa(privateKey, 'private');
  requireValid(keys.signing(kid).equals(createPublicKey(privateKey)));
  return (session: Session) => {
    keys.signing(kid);
    const aud = audience(session, p),
      iat = now();
    const { sub, sessionRef, version, mfaVersion } = session;
    const input =
      encode({ alg: 'RS256', kid, typ: 'JWT' }) +
      '.' +
      encode({
        iss: p.issuer,
        aud,
        sub,
        sessionRef,
        version,
        iat,
        exp: iat + 900,
        jti: randomBytes(24).toString('base64url'),
        amr: mfaVersion ? ['pwd', 'otp'] : ['pwd'],
        mfaVersion,
      });
    return (
      input +
      '.' +
      sign('sha256', Buffer.from(input), {
        key: privateKey,
        padding: constants.RSA_PKCS1_PADDING,
      }).toString('base64url')
    );
  };
}
// Resolver must return only an active, unexpired session joined to current account and factor state.
export function verifier(
  keys: VerificationKeys,
  config: Profile,
  channel: 'web' | 'mobile',
  current: (ref: string) => Promise<Session | null>,
) {
  const p = profile(config);
  requireValid(channel === 'web' || channel === 'mobile');
  return async (token: string) => {
    try {
      requireValid(
        token.length <= 8192 && /^[\w-]+\.[\w-]+\.[\w-]+$/.test(token),
      );
      const [h, b, sig] = token.split('.');
      const header = decode(h),
        { kid } = header;
      requireValid(
        typeof kid === 'string' &&
          header.alg === 'RS256' &&
          header.typ === 'JWT' &&
          Object.keys(header).length === 3,
      );
      const key = keys.lookup(kid);
      const bytes = Buffer.from(sig, 'base64url');
      requireValid(
        bytes.toString('base64url') === sig &&
          verify(
            'sha256',
            Buffer.from(h + '.' + b),
            { key, padding: constants.RSA_PKCS1_PADDING },
            bytes,
          ),
      );
      const c = decode(b);
      const { iat, exp, sessionRef, jti } = c;
      requireValid(
        c.iss === p.issuer &&
          c.aud === p[channel] &&
          typeof iat === 'number' &&
          positive(iat) &&
          iat <= now() &&
          typeof exp === 'number' &&
          positive(exp) &&
          exp > iat &&
          exp - iat <= 900 &&
          exp > now(),
      );
      requireValid(
        typeof sessionRef === 'string' &&
          /^ses_[\w-]{32}$/.test(sessionRef) &&
          typeof jti === 'string' &&
          /^[\w-]{32}$/.test(jti),
      );
      const session = await current(sessionRef);
      requireValid(
        session &&
          session.sessionRef === sessionRef &&
          audience(session, p) === c.aud &&
          session.sub === c.sub &&
          session.version === c.version &&
          session.mfaVersion === c.mfaVersion,
      );
      requireValid(
        JSON.stringify(c.amr) ===
          JSON.stringify(session.mfaVersion ? ['pwd', 'otp'] : ['pwd']) &&
          Object.keys(c).length === (session.mfaVersion ? 10 : 9),
      );
      requireValid(keys.lookup(kid) === key && exp > now());
      return { sub: session.sub, sessionRef, version: session.version, exp };
    } catch {
      return undefined;
    }
  };
}
export function jwksRouter(keys: VerificationKeys) {
  isolated();
  return Router().get('/.well-known/jwks.json', (_req, res) => {
    res.set('Cache-Control', 'no-store');
    try {
      res.json(keys.jwks());
    } catch {
      res.status(503).end();
    }
  });
}
