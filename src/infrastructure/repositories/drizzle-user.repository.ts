import { Inject, Injectable } from '@nestjs/common';
import { eq } from 'drizzle-orm';
import type { UserRepository } from '../../domain/repositories/user.repository';
import { DATABASE, type Database } from '../database/database.provider';
import { users } from '../database/schema';

const columns = {
  id: users.id,
  companyUserId: users.companyUserId,
  fullName: users.fullName,
  passwordHash: users.passwordHash,
  role: users.role,
  isActive: users.isActive,
  authorizationVersion: users.authorizationVersion,
};

@Injectable()
export class DrizzleUserRepository implements UserRepository {
  constructor(@Inject(DATABASE) private readonly db: Database) {}

  async findByCompanyUserId(companyUserId: string) {
    const [user] = await this.db
      .select(columns)
      .from(users)
      .where(eq(users.companyUserId, companyUserId))
      .limit(1);
    return user;
  }

  async findById(id: string) {
    const [user] = await this.db
      .select(columns)
      .from(users)
      .where(eq(users.id, id))
      .limit(1);
    return user;
  }
}
