import type { PublicUser } from '../../domain/entities/user.entity';
export const TOKEN_SERVICE = Symbol('TOKEN_SERVICE');

export type AccessToken = {
  accessToken: string;
  tokenType: 'Bearer';
  expiresIn: number;
};

export interface TokenService {
  issue(
    userId: string,
    role: PublicUser['role'],
    version: number,
    mfaVersion?: number,
    verifiedSessionId?: string,
  ): Promise<AccessToken>;
  verify(
    accessToken: string,
  ): Promise<
    | { id: string; mobile: boolean; sessionId: string; mfaVersion?: number }
    | undefined
  >;
}
