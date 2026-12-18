import { Inject, Module, OnApplicationShutdown } from '@nestjs/common';
import { ConfigModule } from '@nestjs/config';
import { Pool } from 'pg';

import {
  DATABASE,
  DATABASE_POOL,
  databasePoolProvider,
  databaseProvider,
} from './database.provider';

@Module({
  imports: [ConfigModule],
  providers: [databasePoolProvider, databaseProvider],
  exports: [DATABASE],
})
export class DatabaseModule implements OnApplicationShutdown {
  constructor(
    @Inject(DATABASE_POOL)
    private readonly pool: Pool,
  ) {}

  async onApplicationShutdown(): Promise<void> {
    await this.pool.end();
  }
}
