import { Inject, Injectable } from '@nestjs/common';
import { sql } from 'drizzle-orm';
import {
  DATABASE,
  type Database,
} from '../infrastructure/database/database.provider';

@Injectable()
export class HealthService {
  constructor(
    @Inject(DATABASE)
    private readonly db: Database,
  ) {}

  async checkDatabase(): Promise<void> {
    await this.db.execute(sql`SELECT 1`);
  }
}
