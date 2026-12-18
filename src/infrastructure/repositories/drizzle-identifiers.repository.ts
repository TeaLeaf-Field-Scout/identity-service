import { and, eq } from 'drizzle-orm';
import type { IdentifierDirectory } from '../../application/use-cases/public-identifiers';
import type { Database } from '../database/database.provider';
import { users, estates, divisions } from '../database/schema';

export class DrizzleIdentifierDirectory implements IdentifierDirectory {
  constructor(private readonly db: Database) {}
  async usersBy(code: string) {
    return this.db
      .select({ id: users.id, companyUserId: users.companyUserId })
      .from(users)
      .where(eq(users.companyUserId, code))
      .limit(2);
  }
  async estatesBy(code: string) {
    return this.db
      .select({ id: estates.id, code: estates.code })
      .from(estates)
      .where(eq(estates.code, code))
      .limit(2);
  }
  async pairsBy(estate: string, division: string) {
    return this.db
      .select({
        estateId: estates.id,
        divisionId: divisions.id,
        estateCode: estates.code,
        divisionCode: divisions.code,
      })
      .from(estates)
      .innerJoin(divisions, eq(divisions.estateId, estates.id))
      .where(and(eq(estates.code, estate), eq(divisions.code, division)))
      .limit(2);
  }
}
