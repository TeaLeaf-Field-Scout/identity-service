import { Logger, Provider } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { drizzle, type NodePgDatabase } from 'drizzle-orm/node-postgres';
import { Pool } from 'pg';
import { requireDatabaseUrl } from './database-url';
import * as schema from './schema';

export const DATABASE_POOL = Symbol('DATABASE_POOL');
export const DATABASE = Symbol('DATABASE');
export type Database = NodePgDatabase<typeof schema>;

export const databasePoolProvider: Provider = {
  provide: DATABASE_POOL,
  inject: [ConfigService],
  useFactory: (configService: ConfigService) => {
    const pool = new Pool({
      connectionString: requireDatabaseUrl(
        configService.get<string>('DATABASE_URL'),
        'DATABASE_URL',
        'identity_runtime',
      ),
      max: 10,
      connectionTimeoutMillis: 5000,
      idleTimeoutMillis: 30000,
      statement_timeout: 3000,
      query_timeout: 4000,
    });
    const logger = new Logger('DatabasePool');
    pool.on('error', () => logger.warn('Idle database connection lost'));
    return pool;
  },
};

export const databaseProvider: Provider = {
  provide: DATABASE,
  inject: [DATABASE_POOL],
  useFactory: (pool: Pool): Database => {
    return drizzle(pool, { schema });
  },
};
