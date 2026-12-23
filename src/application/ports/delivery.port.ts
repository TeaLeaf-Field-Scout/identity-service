/** Never log proofs or return them to the requesting client. */
export class IdentityDeliveryError extends Error {
  constructor() {
    super('Identity email delivery failed');
    this.name = 'IdentityDeliveryError';
  }
}

export interface IdentityDelivery {
  sendActivation(
    userId: string,
    recipient: string,
    invitation: string,
    expiresAt: Date,
  ): Promise<void>;
  sendRecoveryCode(
    userId: string,
    recipient: string,
    code: string,
    expiresAt: Date,
  ): Promise<void>;
  sendMfaEnrollmentGrant(
    userId: string,
    recipient: string,
    grant: string,
    expiresAt: Date,
  ): Promise<void>;
}
