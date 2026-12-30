import {
  Body,
  Controller,
  Inject,
  Post,
  HttpCode,
  HttpException,
  Req,
  UseGuards,
  ServiceUnavailableException,
} from '@nestjs/common';
import { ApiProperty, ApiBearerAuth, ApiResponse } from '@nestjs/swagger';
import { Transform } from 'class-transformer';
import {
  Matches,
  IsEmail,
  MaxLength,
  IsString,
  MinLength,
} from 'class-validator';
import { createHash, randomBytes } from 'node:crypto';
import { ContactRepository } from '../../infrastructure/repositories/contact.repository';
import {
  PASSWORD_HASHER,
  type PasswordHasher,
} from '../../application/ports/password-hasher.port';
import {
  LOGIN_PROTECTION,
  type LoginProtection,
} from '../../application/ports/login-protection.port';
import { DELIVERY } from '../../application/ports/password-store.port';
import type { IdentityDelivery } from '../../application/ports/delivery.port';
import {
  JwtAuthGuard,
  type AuthenticatedRequest,
} from '../guards/jwt-auth.guard';

class Address {
  @ApiProperty({ format: 'email', maxLength: 254 })
  @Transform(({ value }: { value: unknown }) =>
    typeof value === 'string' ? value.trim().toLowerCase() : value,
  )
  @IsEmail({ allow_utf8_local_part: false })
  @MaxLength(254)
  @Matches(/^[!-~]+$/)
  email!: string;
}
class ContactRequest extends Address {
  @ApiProperty({ writeOnly: true, format: 'password', maxLength: 128 })
  @IsString()
  @MinLength(1)
  @MaxLength(128)
  password!: string;
}
class ContactProofs {
  @ApiProperty({ writeOnly: true, pattern: '^[A-Za-z0-9_-]{43}$' })
  @Matches(/^[A-Za-z0-9_-]{43}$/)
  currentProof!: string;
  @ApiProperty({ writeOnly: true, pattern: '^[A-Za-z0-9_-]{43}$' })
  @Matches(/^[A-Za-z0-9_-]{43}$/)
  proposedProof!: string;
}
const digest = (proof: string) =>
  createHash('sha256').update(proof).digest('hex');

@Controller('api/v1/auth')
@ApiResponse({ status: 400, description: 'Invalid input or proof' })
@ApiResponse({ status: 503, description: 'Contact service unavailable' })
export class ContactController {
  constructor(
    private readonly contacts: ContactRepository,
    @Inject(PASSWORD_HASHER) private readonly passwords: PasswordHasher,
    @Inject(LOGIN_PROTECTION) private readonly limit: LoginProtection,
    @Inject(DELIVERY) private readonly mail: IdentityDelivery | null,
  ) {}
  @Post('user-id/forgot')
  @HttpCode(202)
  @ApiResponse({
    status: 202,
    description: 'Uniform response for any valid address',
  })
  async remind(@Body() body: Address) {
    if (!this.mail?.sendContact) throw new ServiceUnavailableException();
    try {
      if (await this.limit.reserve('remind:' + body.email, 'forgot'))
        void this.reminder(body.email).catch(() => undefined);
    } catch {
      throw new ServiceUnavailableException();
    }
  }
  private async reminder(email: string) {
    const user = await this.contacts.forReminder(email);
    if (!user || !this.mail?.sendContact) return;
    let event = 'reminder_sent';
    try {
      await this.mail.sendContact(user.email, 'reminder', user.company_user_id);
    } catch {
      event = 'reminder_failed';
    }
    await this.contacts.audit(user.id, event);
  }
  @Post('email-change/request')
  @HttpCode(204)
  @ApiBearerAuth()
  @UseGuards(JwtAuthGuard)
  @ApiResponse({ status: 204, description: 'Proofs sent to both mailboxes' })
  @ApiResponse({ status: 401, description: 'Session unavailable' })
  @ApiResponse({ status: 403, description: 'Verification failed' })
  @ApiResponse({ status: 429, description: 'Request limit reached' })
  async request(
    @Req() req: AuthenticatedRequest,
    @Body() body: ContactRequest,
  ) {
    if (!this.mail?.sendContact) throw new ServiceUnavailableException();
    const id = req.currentUser.id;
    try {
      if (
        !(await this.limit.reserve('contact:' + id, 'forgot')) ||
        !(await this.limit.reserve('address:' + body.email, 'forgot'))
      )
        throw new HttpException('Try later', 429);
      const user = await this.contacts.forVerification(id);
      if (
        !user?.email ||
        !(await this.passwords.verify(user.password_hash, body.password))
      )
        throw new HttpException('Verification failed', 403);
      const old = randomBytes(32).toString('base64url'),
        next = randomBytes(32).toString('base64url');
      const args = [
        id,
        req.sessionId,
        digest(old),
        digest(next),
        body.email,
      ] as const;
      await this.contacts.change('begin', ...args);
      try {
        await this.mail.sendContact(user.email, 'current', old);
        await this.mail.sendContact(body.email, 'proposed', next);
      } catch {
        await this.contacts.change('cancel', ...args);
        throw new ServiceUnavailableException();
      }
    } catch (err) {
      this.reject(err);
    }
  }
  @Post('email-change/confirm')
  @HttpCode(204)
  @ApiBearerAuth()
  @UseGuards(JwtAuthGuard)
  @ApiResponse({
    status: 204,
    description: 'Address verified and sessions revoked',
  })
  @ApiResponse({ status: 401, description: 'Session unavailable' })
  @ApiResponse({ status: 409, description: 'Conflicting change' })
  async confirm(@Req() req: AuthenticatedRequest, @Body() body: ContactProofs) {
    try {
      await this.contacts.change(
        'confirm',
        req.currentUser.id,
        req.sessionId,
        digest(body.currentProof),
        digest(body.proposedProof),
        null,
      );
    } catch (err) {
      this.reject(err);
    }
  }
  private reject(error: unknown): never {
    if (error instanceof HttpException) throw error;
    const code = (error as { code?: string })?.code;
    if (code === 'PT400' || code === 'PT401')
      throw new HttpException('Verification failed', Number(code.slice(2)));
    if (code === '23505' || code === '40P01')
      throw new HttpException('Conflicting change', 409);
    throw new ServiceUnavailableException();
  }
}
