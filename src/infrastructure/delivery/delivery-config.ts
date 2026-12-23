import { isEmail } from 'class-validator';

export type SmtpDeliveryConfig = Readonly<{
  provider: 'smtp';
  host: string;
  port: number;
  secure: boolean;
  user?: string;
  password?: string;
  from: string;
  webOrigin: string;
  allowedRecipients: ReadonlySet<string> | null;
}>;

export type IdentityDeliveryConfig = SmtpDeliveryConfig | null;
type ConfigReader = {
  get<T = string>(propertyPath: string): T | undefined;
};

function integer(value: string | undefined, key: string, fallback: number) {
  const raw = value?.trim() || String(fallback);
  const parsed = Number(raw);
  if (!/^\d+$/.test(raw) || parsed < 1 || parsed > 65535)
    throw new Error(`${key} must be an integer from 1 to 65535`);
  return parsed;
}

function boolean(value: string | undefined, key: string, fallback: boolean) {
  if (value === undefined || value === '') return fallback;
  if (value === 'true') return true;
  if (value === 'false') return false;
  throw new Error(`${key} must be true or false`);
}

function webOrigin(value: string | undefined, production: boolean) {
  if (!value) throw new Error('WEB_APP_ORIGIN is required for email delivery');
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error('WEB_APP_ORIGIN must be an origin URL');
  }
  const localHttp =
    url.protocol === 'http:' &&
    ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if (
    url.username ||
    url.password ||
    url.pathname !== '/' ||
    url.search ||
    url.hash ||
    (url.protocol !== 'https:' && !(localHttp && !production))
  ) {
    throw new Error('WEB_APP_ORIGIN must be a secure origin URL');
  }
  return url.origin;
}

export function readIdentityDeliveryConfig(
  config: ConfigReader,
): IdentityDeliveryConfig {
  const provider = config.get<string>('IDENTITY_DELIVERY_PROVIDER') ?? 'disabled';
  const smtpValues = [
    config.get<string>('IDENTITY_SMTP_HOST'),
    config.get<string>('IDENTITY_SMTP_PORT'),
    config.get<string>('IDENTITY_SMTP_USER'),
    config.get<string>('IDENTITY_SMTP_PASSWORD'),
    config.get<string>('IDENTITY_EMAIL_FROM'),
  ];

  if (provider === 'disabled') {
    if (smtpValues.some((value) => !!value?.trim()))
      throw new Error('SMTP settings require IDENTITY_DELIVERY_PROVIDER=smtp');
    return null;
  }
  if (provider !== 'smtp')
    throw new Error('IDENTITY_DELIVERY_PROVIDER must be disabled or smtp');

  const environment = config.get<string>('NODE_ENV') ?? 'development';
  if (environment === 'test')
    throw new Error('SMTP delivery is disabled in automated tests');
  const production = environment === 'production';
  const host = config.get<string>('IDENTITY_SMTP_HOST')?.trim();
  const from = config.get<string>('IDENTITY_EMAIL_FROM')?.trim();
  const user = config.get<string>('IDENTITY_SMTP_USER')?.trim() || undefined;
  const password =
    config.get<string>('IDENTITY_SMTP_PASSWORD') || undefined;
  if (!host || !from || !isEmail(from) || (!!user !== !!password))
    throw new Error('Complete SMTP host, sender, and paired credentials are required');

  const port = integer(
    config.get<string>('IDENTITY_SMTP_PORT'),
    'IDENTITY_SMTP_PORT',
    1025,
  );
  const secure = boolean(
    config.get<string>('IDENTITY_SMTP_SECURE'),
    'IDENTITY_SMTP_SECURE',
    false,
  );
  if (production) {
    if (config.get<string>('IDENTITY_DELIVERY_PRODUCTION_APPROVED') !== 'true')
      throw new Error(
        'Production email delivery requires explicit provider approval',
      );
    if (!secure) throw new Error('Production SMTP must use TLS');
  } else {
    if (!['localhost', '127.0.0.1', '[::1]'].includes(host))
      throw new Error('Development SMTP must use a loopback mail sink');
    const rawAllowlist = config
      .get<string>('IDENTITY_DELIVERY_ALLOWED_RECIPIENTS')
      ?.split(',')
      .map((item) => item.trim().toLowerCase())
      .filter(Boolean);
    if (!rawAllowlist?.length || rawAllowlist.some((item) => !isEmail(item)))
      throw new Error(
        'Development email delivery requires an exact recipient allowlist',
      );
    if (new Set(rawAllowlist).size !== rawAllowlist.length)
      throw new Error('Development email recipient allowlist has duplicates');
    return {
      provider: 'smtp',
      host,
      port,
      secure,
      user,
      password,
      from,
      webOrigin: webOrigin(
        config.get<string>('WEB_APP_ORIGIN'),
        production,
      ),
      allowedRecipients: new Set(rawAllowlist),
    };
  }

  return {
    provider: 'smtp',
    host,
    port,
    secure,
    user,
    password,
    from,
    webOrigin: webOrigin(config.get<string>('WEB_APP_ORIGIN'), production),
    allowedRecipients: null,
  };
}
