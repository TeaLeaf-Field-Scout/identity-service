import { argon2id, hash, verify } from 'argon2';
import {
  MalformedPasswordHashError,
  type PasswordHasher,
} from '../../application/ports/password-hasher.port';

const settings = {
  type: argon2id,
  memoryCost: 65536,
  timeCost: 3,
  parallelism: 1,
} as const;

// Restrict persisted parameters before handing untrusted storage to the native verifier.
const storedHash =
  /^\$argon2id\$v=19\$m=65536,t=3,p=1\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$/;

export class Argon2PasswordService implements PasswordHasher {
  hash(password: string) {
    return hash(password, settings);
  }

  async verify(encoded: string, password: string) {
    if (!storedHash.test(encoded)) throw new MalformedPasswordHashError();
    return verify(encoded, password);
  }
}
