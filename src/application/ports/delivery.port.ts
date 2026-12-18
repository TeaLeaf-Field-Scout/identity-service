/** Never log proofs or return them to the requesting client. */
export interface IdentityDelivery {
  sendActivation(
    userId: string,
    invitation: string,
    expiresAt: Date,
  ): Promise<void>;
  sendRecoveryCode(
    userId: string,
    code: string,
    expiresAt: Date,
  ): Promise<void>;
}
