import { Logger } from '@nestjs/common';
import { isEmail } from 'class-validator';
import nodemailer from 'nodemailer';
import { domainToASCII } from 'node:url';
import { createHmac, randomUUID } from 'node:crypto';
import { renderIdentityEmail, type IdentityEmail } from './identity-email';
import type {
  IdentityDelivery,
  DeliveryReceipt,
  SecurityNotice,
} from '../../application/ports/delivery.port';
import { IdentityDeliveryError } from '../../application/ports/delivery.port';
import type { SmtpDeliveryConfig } from './delivery-config';

type MailMessage = {
  raw?: Buffer;
  envelope?: { from: string; to: string[] };
  messageId: string;
  from: string;
  to: string;
  subject: string;
  text: string;
  html: string;
};

interface MailTransport {
  sendMail(
    message: MailMessage,
  ): Promise<{ accepted: unknown[]; response: string }>;
}

function smtpCode(response: string) {
  return /^2[0-9]{2}(?:[ -]|$)/.test(response)
    ? Number(response.slice(0, 3))
    : undefined;
}

export class SmtpIdentityDelivery implements IdentityDelivery {
  private readonly logger = new Logger(SmtpIdentityDelivery.name);
  private readonly transport: MailTransport;

  constructor(
    private readonly config: SmtpDeliveryConfig,
    transport?: MailTransport,
  ) {
    this.transport =
      transport ??
      nodemailer.createTransport({
        host: config.host,
        port: config.port,
        secure: config.secure,
        ...(config.user && config.password
          ? { auth: { user: config.user, pass: config.password } }
          : {}),
        connectionTimeout: 10_000,
        greetingTimeout: 10_000,
        socketTimeout: 20_000,
        logger: false,
        debug: false,
      });
  }

  // Authenticate the exact MIME bytes and SMTP envelope independently of SMTP AUTH.
  private async signedMessage(mail: MailMessage, key: string) {
    const { message } = await nodemailer
      .createTransport({
        streamTransport: true,
        buffer: true,
        newline: 'windows',
      })
      .sendMail(mail);
    if (!Buffer.isBuffer(message)) throw new IdentityDeliveryError();
    const raw = message;
    const timestamp = Date.now().toString();
    const mac = createHmac('sha256', Buffer.from(key, 'base64url'))
      .update(JSON.stringify(['identity-v1', timestamp, mail.from, mail.to]))
      .update(raw)
      .digest('base64url');
    return {
      ...mail,
      envelope: { from: mail.from, to: [mail.to] },
      raw: Buffer.concat([
        Buffer.from('X-Identity-Proof: ' + timestamp + '.' + mac + '\r\n'),
        raw,
      ]),
    };
  }

  acceptsRecipient(recipient: string): boolean {
    const to = recipient.trim().toLowerCase();
    return (
      isEmail(to) &&
      (!this.config.allowedRecipients || this.config.allowedRecipients.has(to))
    );
  }

  private async send(
    recipient: string,
    message: IdentityEmail,
  ): Promise<DeliveryReceipt> {
    const normalized = recipient.trim().toLowerCase();
    const split = normalized.lastIndexOf('@') + 1;
    const to = this.config.relayKey
      ? normalized.slice(0, split) + domainToASCII(normalized.slice(split))
      : normalized;
    const attemptId = randomUUID();
    const context = { attemptId, kind: message.kind, transport: 'smtp' };
    if (!this.acceptsRecipient(normalized) || !this.acceptsRecipient(to)) {
      this.logger.warn({ ...context, status: 'policy' });
      throw new IdentityDeliveryError('policy');
    }
    let receipt: DeliveryReceipt;
    try {
      const mail = {
        from: this.config.from,
        to,
        messageId:
          '<' + attemptId + '@' + this.config.from.split('@').pop() + '>',
        ...renderIdentityEmail(message, this.config.webOrigin),
      };
      const result = await this.transport.sendMail(
        this.config.relayKey
          ? await this.signedMessage(mail, this.config.relayKey)
          : mail,
      );
      const code = smtpCode(result.response);
      if (
        !Array.isArray(result.accepted) ||
        result.accepted.length !== 1 ||
        result.accepted[0] !== to ||
        !code ||
        code >= 300
      )
        throw new IdentityDeliveryError();
      receipt = { attemptId, status: 'relay_accepted', responseCode: code };
    } catch (error) {
      const code =
        error &&
        typeof error === 'object' &&
        'responseCode' in error &&
        typeof error.responseCode === 'number' &&
        Number.isInteger(error.responseCode) &&
        error.responseCode >= 400 &&
        error.responseCode <= 599
          ? error.responseCode
          : undefined;
      // A forwarding relay may map a lost upstream acknowledgement to a local rejection.
      const beforeData =
        error &&
        typeof error === 'object' &&
        'command' in error &&
        (error.command === 'RCPT TO' || error.command === 'MAIL FROM');
      const reason =
        code && beforeData
          ? code < 500
            ? 'temporary'
            : 'permanent'
          : 'uncertain';
      this.logger.error({ ...context, status: reason, responseCode: code });
      throw new IdentityDeliveryError(reason);
    }
    this.logger.log({ ...context, ...receipt });
    return receipt;
  }

  sendActivation(
    _userId: string,
    recipient: string,
    invitation: string,
    expiresAt: Date,
    companyUserId?: string,
  ) {
    return this.send(recipient, {
      kind: 'activation',
      invitation,
      expiresAt,
      companyUserId,
    });
  }

  sendRecoveryCode(
    _userId: string,
    recipient: string,
    code: string,
    expiresAt: Date,
  ) {
    return this.send(recipient, { kind: 'recovery', code, expiresAt });
  }

  sendMfaEnrollmentGrant(
    _userId: string,
    recipient: string,
    grant: string,
    expiresAt: Date,
  ) {
    return this.send(recipient, { kind: 'enrollment', code: grant, expiresAt });
  }

  sendContact(
    recipient: string,
    kind: 'reminder' | 'current' | 'proposed',
    value: string,
  ) {
    return this.send(recipient, { kind, value });
  }
  sendSecurityNotice(
    _userId: string,
    recipient: string,
    notice: SecurityNotice,
  ) {
    return this.send(recipient, { kind: 'security', notice });
  }
}
