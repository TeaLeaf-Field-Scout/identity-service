import { randomUUID } from 'node:crypto';
import type { PublicUser } from '../../domain/entities/user.entity';
import type { SessionStore } from '../../application/ports/session.port';
import { JwtService } from '@nestjs/jwt';
import type {
  AccessToken,
  TokenService,
} from '../../application/ports/token-service.port';
import type { readAuthConfig } from './auth-config';

import { readFileSync } from 'node:fs';
const central = process.env.CENTRAL_SERVICE === 'identity';
const signing = central ? readFileSync('/run/sign.pem') : undefined;
const verifying = central ? readFileSync('/run/verify.pem') : undefined;
const kid = process.env.CENTRAL_KID;
if (central && !kid) throw new Error('Missing signing key ID');
const uuid = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i;

export class JwtTokenService implements TokenService {
  constructor(
    private readonly jwt: JwtService,
    private readonly config: ReturnType<typeof readAuthConfig>,
    private readonly sessions: SessionStore,
  ) {}

  async issue(
    id: string,
    role: PublicUser['role'],
    version: number,
    mfaVersion?: number,
    verifiedSessionId?: string,
  ): Promise<AccessToken> {
    const { secret, issuer, audience, expiresIn } = this.config;
    if ((role === 'ADMINISTRATOR') !== (mfaVersion !== undefined))
      throw new Error('Invalid assurance');
    const sid = verifiedSessionId ?? randomUUID();
    const iat = Math.floor(Date.now() / 1000);
    const accessToken = await this.jwt.signAsync(
      {
        iat,
        sid,
        jti: randomUUID(),
        version,
        amr: mfaVersion === undefined ? ['pwd'] : ['pwd', 'otp'],
        mfaVersion,
      },
      {
        secret: signing ?? secret,
        ...(central ? { keyid: kid } : {}),
        issuer,
        audience: role === 'FIELD_WORKER' ? audience + '-mobile' : audience,
        expiresIn,
        algorithm: central ? 'RS256' : 'HS256',
        subject: id,
      },
    );
    await this.sessions.create(
      { id: sid, userId: id, version },
      role,
      new Date((iat + expiresIn) * 1000),
    );
    return { accessToken, tokenType: 'Bearer', expiresIn };
  }

  async verify(accessToken: string) {
    const { secret, issuer, audience } = this.config;
    try {
      if (
        central &&
        (
          this.jwt.decode(accessToken, { complete: true }) as {
            header?: { kid?: string };
          } | null
        )?.header?.kid !== kid
      )
        return;
      const claims = await this.jwt.verifyAsync<{
        sub?: unknown;
        aud?: unknown;
        sid?: unknown;
        jti?: unknown;
        version?: unknown;
        exp?: unknown;
        iat?: unknown;
        amr?: unknown;
        mfaVersion?: unknown;
      }>(accessToken, {
        secret: verifying ?? secret,
        issuer,
        audience: [audience, audience + '-mobile'],
        algorithms: central ? ['RS256'] : ['HS256'],
      });
      if (
        !Number.isSafeInteger(claims.exp) ||
        !Number.isSafeInteger(claims.iat)
      )
        return;
      if (claims.aud !== audience && claims.aud !== audience + '-mobile')
        return;
      const mobile = claims.aud !== audience;
      if (typeof claims.sub !== 'string' || !uuid.test(claims.sub)) return;
      if (
        typeof claims.iat !== 'number' ||
        typeof claims.exp !== 'number' ||
        claims.iat > Math.floor(Date.now() / 1000) ||
        claims.exp <= claims.iat ||
        claims.exp - claims.iat > this.config.expiresIn ||
        typeof claims.sid !== 'string' ||
        !uuid.test(claims.sid) ||
        typeof claims.jti !== 'string' ||
        !uuid.test(claims.jti) ||
        typeof claims.version !== 'number' ||
        !Number.isSafeInteger(claims.version) ||
        claims.version < 1
      )
        return;
      if (
        !(await this.sessions.active({
          id: claims.sid,
          userId: claims.sub,
          version: claims.version,
        }))
      )
        return;
      if (
        claims.mfaVersion === undefined &&
        Array.isArray(claims.amr) &&
        claims.amr.length === 1 &&
        claims.amr[0] === 'pwd'
      )
        return {
          id: claims.sub,
          mobile,
          sessionId: claims.sid,
          version: claims.version,
          exp: claims.exp,
        };
      if (
        typeof claims.mfaVersion === 'number' &&
        Number.isSafeInteger(claims.mfaVersion) &&
        claims.mfaVersion > 0 &&
        Array.isArray(claims.amr) &&
        claims.amr.length === 2 &&
        claims.amr[0] === 'pwd' &&
        claims.amr[1] === 'otp'
      ) {
        return {
          id: claims.sub,
          mobile,
          sessionId: claims.sid,
          mfaVersion: claims.mfaVersion,
          version: claims.version,
          exp: claims.exp,
        };
      }
    } catch (error) {
      if (
        error instanceof Error &&
        ['JsonWebTokenError', 'TokenExpiredError', 'NotBeforeError'].includes(
          error.name,
        )
      )
        return;
      throw error;
    }
  }
}
