export const LOGIN_PROTECTION = Symbol('LOGIN_PROTECTION');
export interface LoginProtection {
  reserve(
    companyUserId: string,
    purpose?: 'login' | 'forgot',
  ): Promise<boolean>;
  record(success: boolean, userId?: string): Promise<void>;
}
