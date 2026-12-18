export function requireDatabaseUrl(
  value: string | undefined,
  variable: 'DATABASE_URL' | 'MIGRATION_DATABASE_URL',
  role: 'identity_runtime' | 'identity_migrator',
): string {
  const error = new Error(
    `${variable} must be a PostgreSQL URL with credentials for ${role} and a database name`,
  );
  if (!value) throw error;

  try {
    const url = new URL(value);
    if (
      !['postgres:', 'postgresql:'].includes(url.protocol) ||
      !url.hostname ||
      decodeURIComponent(url.username) !== role ||
      !decodeURIComponent(url.password) ||
      !/^\/[^/]+$/.test(url.pathname) ||
      url.port === '0' ||
      url.hash ||
      [...url.searchParams.keys()].some((key) => key !== 'sslmode')
    ) {
      throw error;
    }
    decodeURIComponent(url.pathname);
  } catch {
    throw error;
  }
  return value;
}
