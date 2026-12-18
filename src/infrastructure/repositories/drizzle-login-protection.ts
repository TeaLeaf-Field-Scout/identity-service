import { createHmac } from 'node:crypto';
import { Inject, Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { sql } from 'drizzle-orm';
import type { LoginProtection } from '../../application/ports/login-protection.port';
import { DATABASE, type Database } from '../database/database.provider';
import { loginWindows as w, securityEvents } from '../database/schema';
import { readAuthConfig } from '../security/auth-config';
@Injectable()
export class DrizzleLoginProtection implements LoginProtection {
  constructor(
    @Inject(DATABASE) private readonly db: Database,
    private readonly config: ConfigService,
  ) {}
  async reserve(companyUserId: string, purpose: 'login' | 'forgot' = 'login') {
    const { secret, windowMs, limit } = readAuthConfig(this.config);
    const digest = createHmac('sha256', secret)
      .update(purpose + '-window:')
      .update(companyUserId)
      .digest('hex');
    const expired = sql`${w.startedAt} <= now() - ${windowMs}::integer * interval '1 millisecond'`;
    const [row] = await this.db
      .insert(w)
      .values({ digest, startedAt: sql`now()`, attempts: 1 })
      .onConflictDoUpdate({
        target: w.digest,
        set: {
          startedAt: sql`case when ${expired} then now() else ${w.startedAt} end`,
          attempts: sql`case when ${expired} then 1 else least(${limit + 1},${w.attempts}+1) end`,
        },
      })
      .returning({ attempts: w.attempts });
    if (row.attempts <= limit) return true;
    await this.db.insert(securityEvents).values({ event: 'login_limited' });
    return false;
  }
  async record(success: boolean, userId?: string) {
    await this.db.insert(securityEvents).values({
      userId,
      event: success ? 'password_verified' : 'password_rejected',
    });
  }
}
