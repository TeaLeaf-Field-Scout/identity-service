export type DeliveryFailure =
  'temporary' | 'permanent' | 'uncertain' | 'policy';
export type DeliveryReceipt = Readonly<{
  attemptId: string;
  status: 'relay_accepted' | 'provider_accepted' | 'captured';
  responseCode?: number;
}>;
export type SecurityNotice =
  'password_changed' | 'mfa_enrolled' | 'account_activated';

/** Never log proofs or return them to the requesting client. */
export class IdentityDeliveryError extends Error {
  constructor(readonly reason: DeliveryFailure = 'uncertain') {
    super('Identity email delivery failed');
    this.name = 'IdentityDeliveryError';
  }
}

export interface IdentityDelivery {
  sendContact?(
    recipient: string,
    kind: 'reminder' | 'current' | 'proposed',
    value: string,
  ): Promise<DeliveryReceipt>;
  sendSecurityNotice(
    userId: string,
    recipient: string,
    notice: SecurityNotice,
  ): Promise<DeliveryReceipt>;
  acceptsRecipient?(recipient: string): boolean;
  sendActivation(
    userId: string,
    recipient: string,
    invitation: string,
    expiresAt: Date,
    companyUserId?: string,
  ): Promise<DeliveryReceipt>;
  sendRecoveryCode(
    userId: string,
    recipient: string,
    code: string,
    expiresAt: Date,
  ): Promise<DeliveryReceipt>;
  sendMfaEnrollmentGrant(
    userId: string,
    recipient: string,
    grant: string,
    expiresAt: Date,
  ): Promise<DeliveryReceipt>;
}
