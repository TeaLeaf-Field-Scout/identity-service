import { isIP } from 'node:net';
import { isEmail } from 'class-validator';

export type SmtpDeliveryConfig = Readonly<{
  provider: 'smtp';
  synthetic?: boolean;
  relayKey?: string;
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
  const host = url.hostname.replace(/\.$/, '');
  if (
    production &&
    (!host.includes('.') ||
      host === 'localhost' ||
      host.endsWith('.localhost') ||
      isIP(host) ||
      host.startsWith('['))
  )
    throw new Error('Production requires a public HTTPS company origin');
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
  const provider =
    config.get<string>('IDENTITY_DELIVERY_PROVIDER') ?? 'disabled';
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
  const synthetic = provider === 'mailpit';
  if (provider !== 'smtp' && !synthetic)
    throw new Error(
      'IDENTITY_DELIVERY_PROVIDER must be disabled, mailpit or smtp',
    );

  const environment = config.get<string>('NODE_ENV') ?? 'development';
  if (environment === 'test')
    throw new Error('SMTP delivery is disabled in automated tests');
  const mode =
    config.get<string>('IDENTITY_DELIVERY_RECIPIENT_MODE') ?? 'restricted';
  if (mode !== 'restricted' && mode !== 'account')
    throw new Error('Invalid recipient mode');
  const production = environment === 'production';
  const host = config.get<string>('IDENTITY_SMTP_HOST')?.trim();
  const from = config.get<string>('IDENTITY_EMAIL_FROM')?.trim();
  const user = config.get<string>('IDENTITY_SMTP_USER')?.trim() || undefined;
  const password = config.get<string>('IDENTITY_SMTP_PASSWORD') || undefined;
  if (!host || !from || !isEmail(from) || !!user !== !!password)
    throw new Error(
      'Complete SMTP host, sender, and paired credentials are required',
    );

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
  if (
    synthetic &&
    (environment !== 'development' ||
      host !== '127.0.0.1' ||
      port !== 1025 ||
      user ||
      password ||
      !from.toLowerCase().endsWith('.invalid'))
  )
    throw new Error(
      'Mailpit requires isolated loopback and synthetic identities',
    );
  if (mode === 'account') {
    const relayKey = config.get<string>('IDENTITY_DELIVERY_RELAY_KEY');
    if (
      environment !== 'development' ||
      synthetic ||
      host !== '127.0.0.1' ||
      port !== 2465 ||
      !secure ||
      user !== 'identity' ||
      !password ||
      !relayKey ||
      !/^[A-Za-z0-9_-]{43}$/.test(relayKey) ||
      Buffer.from(relayKey, 'base64url').toString('base64url') !== relayKey ||
      new Set(relayKey).size < 16 ||
      relayKey === password ||
      config.get<string>('IDENTITY_DELIVERY_ALLOWED_RECIPIENTS')?.trim()
    )
      throw new Error(
        'Account delivery requires the authenticated private TLS relay and a distinct signing key',
      );
    return {
      provider: 'smtp',
      host,
      port,
      secure,
      user,
      password,
      from,
      relayKey,
      webOrigin: webOrigin(config.get<string>('WEB_APP_ORIGIN'), false),
      allowedRecipients: null,
    };
  }
  if (production) {
    if (config.get<string>('IDENTITY_DELIVERY_RECIPIENT_MODE') !== undefined)
      throw new Error(
        'Development recipient modes are unavailable in production',
      );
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
    if (
      synthetic &&
      rawAllowlist.some((address) => !address.endsWith('.invalid'))
    )
      throw new Error('Mailpit accepts only approved synthetic addresses');
    const origin = webOrigin(config.get<string>('WEB_APP_ORIGIN'), false);
    if (
      synthetic &&
      !['localhost', '127.0.0.1', '[::1]'].includes(new URL(origin).hostname)
    )
      throw new Error('Mailpit requires a loopback web origin');
    return {
      provider: 'smtp',
      synthetic,
      host,
      port,
      secure,
      user,
      password,
      from,
      webOrigin: origin,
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
