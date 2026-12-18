import { config } from 'dotenv';
import { defineConfig } from 'drizzle-kit';
import { requireDatabaseUrl } from './src/infrastructure/database/database-url';

config({ path: '.env.migration', quiet: true });
const databaseUrl = requireDatabaseUrl(
  process.env.MIGRATION_DATABASE_URL,
  'MIGRATION_DATABASE_URL',
  'identity_migrator',
);

export default defineConfig({
  schema: './src/infrastructure/database/schema/index.ts',
  out: './drizzle',
  dialect: 'postgresql',
  migrations: { schema: 'drizzle', table: '__drizzle_migrations' },
  dbCredentials: {
    url: databaseUrl,
  },
  strict: true,
  verbose: true,
});
