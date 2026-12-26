export const PASSWORD_STORE = Symbol('PASSWORD_STORE');
export const DELIVERY = Symbol('DELIVERY');
export type Proof = { digest: string; expiresAt: Date };
export interface PasswordStore {
  request(
    companyUserId: string,
    proof: Proof,
    codeDigest: string,
  ): Promise<{ userId: string; email: string } | undefined>;
  exchange(digest: string, codeDigest: string, reset: Proof): Promise<boolean>;
  inspect(
    digest: string,
  ): Promise<
    | {
        userId: string;
        companyUserId: string;
        fullName: string;
        requiresMfaEnrollment: boolean;
      }
    | undefined
  >;
  replace(
    hash: string,
    authority:
      | { purpose: 'activation' | 'reset'; digest: string }
      | {
          purpose: 'change';
          userId: string;
          version: number;
          sessionId: string;
        },
  ): Promise<boolean>;
}
