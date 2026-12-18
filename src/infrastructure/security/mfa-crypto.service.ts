import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  randomBytes,
} from 'node:crypto';
import type { ConfigService } from '@nestjs/config';
import { generateSecret, generateURI, verify } from 'otplib';
import QRCode from 'qrcode';
import type { MfaCrypto } from '../../application/ports/mfa.port';

function key(value: string) {
  const decoded = Buffer.from(value, 'base64url');
  if (
    decoded.length !== 32 ||
    decoded.toString('base64url') !== value ||
    new Set(decoded).size < 16
  ) {
    throw new Error(
      'MFA keys must be canonical random 32-byte base64url values',
    );
  }
  return decoded;
}

export class MfaCryptoService implements MfaCrypto {
  private readonly keys = new Map<string, Buffer>();
  private readonly active?: string;
  private readonly issuer?: string;
  private readonly recoveryKey?: Buffer;

  constructor(config: Pick<ConfigService, 'get'>) {
    const active = config.get<string>('MFA_ENCRYPTION_ACTIVE_KEY_ID');
    const keys = config.get<string>('MFA_ENCRYPTION_KEYS');
    const issuer = config.get<string>('MFA_TOTP_ISSUER');
    const recovery = config.get<string>('MFA_PROOF_DIGEST_KEY');
    if (
      ![active, keys, issuer, recovery].some(Boolean) &&
      config.get<string>('NODE_ENV') !== 'production'
    )
      return;
    if (
      !active ||
      !keys ||
      !issuer?.trim() ||
      issuer.includes(':') ||
      !recovery
    )
      throw new Error('Complete MFA key and issuer configuration is required');
    for (const entry of keys.split(',')) {
      const [id, value, extra] = entry.split('=');
      if (
        !id ||
        !/^[A-Za-z0-9_-]{1,32}$/.test(id) ||
        !value ||
        extra !== undefined ||
        this.keys.has(id)
      )
        throw new Error('Invalid MFA keyring');
      this.keys.set(id, key(value));
    }
    if (!this.keys.has(active))
      throw new Error('Active MFA key is missing from the keyring');
    this.recoveryKey = key(recovery);
    const jwt = config.get<string>('JWT_SECRET');
    const jwtKey = jwt ? Buffer.from(jwt, 'base64url') : undefined;
    const encryptionKeys = [...this.keys.values()];
    if (
      new Set(encryptionKeys.map((value) => value.toString('base64url')))
        .size !== encryptionKeys.length ||
      encryptionKeys.some(
        (value) =>
          value.equals(this.recoveryKey!) || (jwtKey && value.equals(jwtKey)),
      ) ||
      jwtKey?.equals(this.recoveryKey)
    ) {
      throw new Error(
        'MFA encryption, recovery, and JWT keys must be distinct',
      );
    }
    this.active = active;
    this.issuer = issuer;
  }

  reference() {
    return randomBytes(32).toString('base64url');
  }
  digest(reference: string) {
    return createHash('sha256').update(reference).digest('hex');
  }

  recoveryDigest(code: string, userId: string) {
    if (!this.recoveryKey) throw new Error('MFA configuration unavailable');
    return createHmac('sha256', this.recoveryKey)
      .update(userId)
      .update(':')
      .update(code)
      .digest('hex');
  }

  generateSecret() {
    return generateSecret({ length: 20 });
  }

  encrypt(secret: string, binding: string) {
    const key = this.active && this.keys.get(this.active);
    if (!key) throw new Error('MFA configuration unavailable');
    const nonce = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', key, nonce);
    cipher.setAAD(Buffer.from(binding));
    const encrypted = Buffer.concat([
      cipher.update(secret, 'utf8'),
      cipher.final(),
    ]);
    return [
      this.active,
      ...[nonce, cipher.getAuthTag(), encrypted].map((part) =>
        part.toString('base64url'),
      ),
    ].join('.');
  }

  decrypt(secret: string, binding: string) {
    const [id, nonce, tag, encrypted, extra] = secret.split('.');
    const key = this.keys.get(id);
    if (!key || !nonce || !tag || !encrypted || extra !== undefined)
      throw new Error('MFA secret unavailable');
    const decipher = createDecipheriv(
      'aes-256-gcm',
      key,
      Buffer.from(nonce, 'base64url'),
      { authTagLength: 16 },
    );
    decipher.setAAD(Buffer.from(binding));
    decipher.setAuthTag(Buffer.from(tag, 'base64url'));
    return Buffer.concat([
      decipher.update(Buffer.from(encrypted, 'base64url')),
      decipher.final(),
    ]).toString('utf8');
  }

  async enrollment(secret: string, companyUserId: string) {
    if (!this.issuer) throw new Error('MFA configuration unavailable');
    const uri = generateURI({
      issuer: this.issuer,
      label: companyUserId,
      secret,
      algorithm: 'sha1',
      digits: 6,
      period: 30,
    });
    return {
      qrCodeImage: await QRCode.toDataURL(uri),
      setupKey: secret,
      accountLabel: companyUserId,
    };
  }

  async verify(secret: string, token: string, now: Date) {
    const result = await verify({
      secret,
      token,
      epoch: Math.floor(now.getTime() / 1000),
      epochTolerance: [30, 0],
      algorithm: 'sha1',
      digits: 6,
      period: 30,
    });
    return result.valid && 'timeStep' in result ? result.timeStep : undefined;
  }
}
