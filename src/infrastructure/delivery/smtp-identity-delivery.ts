import { Logger } from '@nestjs/common';
import { isEmail } from 'class-validator';
import nodemailer from 'nodemailer';
import type { IdentityDelivery } from '../../application/ports/delivery.port';
import { IdentityDeliveryError } from '../../application/ports/delivery.port';
import type { SmtpDeliveryConfig } from './delivery-config';

type MailMessage = {
  from: string;
  to: string;
  subject: string;
  text: string;
  html: string;
};

interface MailTransport {
  sendMail(message: MailMessage): Promise<unknown>;
}

function escapeHtml(value: string) {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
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

  private async send(
    recipient: string,
    subject: string,
    text: string,
    html: string,
  ) {
    const to = recipient.trim().toLowerCase();
    if (
      !isEmail(to) ||
      (this.config.allowedRecipients &&
        !this.config.allowedRecipients.has(to))
    )
      throw new IdentityDeliveryError();
    try {
      await this.transport.sendMail({
        from: this.config.from,
        to,
        subject,
        text,
        html,
      });
    } catch {
      this.logger.error('Outbound identity email delivery failed');
      throw new IdentityDeliveryError();
    }
  }

  async sendActivation(
    _userId: string,
    recipient: string,
    invitation: string,
    expiresAt: Date,
  ) {
    const link = new URL('/activate', this.config.webOrigin);
    link.searchParams.set('token', invitation);
    const expiry = expiresAt.toISOString();
    const escapedLink = escapeHtml(link.toString());
    await this.send(
      recipient,
      'Activate your TeaLeaf Field Scout account',
      `Use this one-time link to activate your account: ${link}\n\nIt expires at ${expiry}. If you did not expect this invitation, contact your company Administrator.`,
      `<p>Use this one-time link to activate your account:</p><p><a href="${escapedLink}">Activate account</a></p><p>It expires at ${escapeHtml(expiry)}. If you did not expect this invitation, contact your company Administrator.</p>`,
    );
  }

  async sendRecoveryCode(
    _userId: string,
    recipient: string,
    code: string,
    expiresAt: Date,
  ) {
    const expiry = expiresAt.toISOString();
    await this.send(
      recipient,
      'Your TeaLeaf Field Scout password recovery code',
      `Your one-time password recovery code is: ${code}\n\nIt expires at ${expiry}. If you did not request this, ignore this message.`,
      `<p>Your one-time password recovery code is:</p><p><strong>${escapeHtml(code)}</strong></p><p>It expires at ${escapeHtml(expiry)}. If you did not request this, ignore this message.</p>`,
    );
  }

  async sendMfaEnrollmentGrant(
    _userId: string,
    recipient: string,
    grant: string,
    expiresAt: Date,
  ) {
    const expiry = expiresAt.toISOString();
    await this.send(
      recipient,
      'Administrator MFA enrollment authorization',
      `A verified operator authorized this one-time Administrator enrollment grant: ${grant}\n\nIt expires at ${expiry} and can be used once. Enter it only in the official TeaLeaf Field Scout login form. If you did not arrange this enrollment, contact your company security administrator immediately.`,
      `<p>A verified operator authorized this one-time Administrator enrollment grant:</p><p><strong>${escapeHtml(grant)}</strong></p><p>It expires at ${escapeHtml(expiry)} and can be used once. Enter it only in the official TeaLeaf Field Scout login form. If you did not arrange this enrollment, contact your company security administrator immediately.</p>`,
    );
  }
}
