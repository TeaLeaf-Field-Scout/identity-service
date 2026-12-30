import { Inject, Injectable, Logger } from '@nestjs/common';
import { ContactRepository } from '../repositories/contact.repository';
import { DELIVERY } from '../../application/ports/password-store.port';
import type {
  IdentityDelivery,
  SecurityNotice,
} from '../../application/ports/delivery.port';

@Injectable()
export class SecurityNotices {
  private readonly logger = new Logger(SecurityNotices.name);
  constructor(
    private readonly contacts: ContactRepository,
    @Inject(DELIVERY) private readonly delivery: IdentityDelivery | null,
  ) {}
  // Authentication has already committed. Never repeat a security mutation on transport failure.
  async committed(userId: string, notice: SecurityNotice) {
    let outcome = 'unavailable';
    try {
      const email = await this.contacts.address(userId);
      if (email && this.delivery) {
        outcome = 'failed';
        await this.delivery.sendSecurityNotice(userId, email, notice);
        outcome = 'accepted';
      }
    } catch {
      this.logger.warn('Security notice delivery unavailable');
    }
    try {
      await this.contacts.audit(userId, notice + '_' + outcome);
    } catch {
      this.logger.warn('Security notice audit unavailable');
    }
  }
}
