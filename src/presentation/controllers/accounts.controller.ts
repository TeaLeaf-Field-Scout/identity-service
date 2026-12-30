import { Throttle, ThrottlerGuard } from '@nestjs/throttler';
import { randomUUID } from 'node:crypto';
import { Transform, Type } from 'class-transformer';
import {
  manageUsers,
  reviewKeys,
  eligibleV1,
  type ReviewKey,
} from '../../domain/permissions';
import {
  Get,
  Put,
  Body,
  Controller,
  Post,
  Delete,
  HttpCode,
  Req,
  UseGuards,
  Param,
  ParseUUIDPipe,
  BadRequestException,
  ServiceUnavailableException,
  ConflictException,
  ForbiddenException,
  Injectable,
  type ExecutionContext,
} from '@nestjs/common';
import { ManagedGrants, CreationResult } from '../dto/identity-responses';
import {
  ApiOkResponse,
  ApiCreatedResponse,
  ApiResponse,
  ApiBearerAuth,
  ApiProperty,
  ApiSchema,
  ApiTags,
} from '@nestjs/swagger';
import {
  IsArray,
  ArrayMaxSize,
  ValidateNested,
  IsUUID,
  IsInt,
  Min,
  IsISO8601,
  ValidateIf,
  IsEmail,
  IsIn,
  Matches,
  MaxLength,
} from 'class-validator';
import {
  Accounts,
  ActivationDeliveryFailed,
  ActivationRecipientDenied,
} from '../../application/use-cases/accounts';
import { Authorization } from '../../application/use-cases/authorization';
import { Denied, Conflict } from '../../application/ports/accounts.port';
import { USER_ROLES, type PublicUser } from '../../domain/entities/user.entity';
import { targets, type Target } from '../../domain/accounts';

import {
  JwtAuthGuard,
  type AuthenticatedRequest,
} from '../guards/jwt-auth.guard';
import { authFailure } from './mfa-errors';
import { principal } from './access.controller';
class ReviewItem {
  @ApiProperty({ format: 'uuid' }) @IsUUID() estateId!: string;
  @ApiProperty({ format: 'uuid' }) @IsUUID() divisionId!: string;
  @ApiProperty({ enum: [...reviewKeys] })
  @IsIn(reviewKeys)
  permission!: ReviewKey;
  @ApiProperty({ required: false, format: 'date-time' })
  @ValidateIf((_o, v: unknown) => v !== undefined)
  @IsISO8601({ strict: true })
  @Matches(/T.*(Z|[+-]\d\d:\d\d)$/)
  expiresAt?: string;
}
class GrantSet {
  @ApiProperty({ minimum: 1 }) @IsInt() @Min(1) version!: number;
  @ApiProperty({ type: [ReviewItem], maxItems: 100 })
  @IsArray()
  @ArrayMaxSize(100)
  @ValidateNested({ each: true })
  @Type(() => ReviewItem)
  grants!: ReviewItem[];
}
@ApiSchema({ additionalProperties: false })
class CreateAccount {
  @ApiProperty({ maxLength: 150, description: 'Trimmed before validation' })
  @Transform(({ value }: { value: unknown }) =>
    typeof value === 'string' ? value.trim() : value,
  )
  @Matches(/\S/u)
  @MaxLength(150)
  fullName!: string;

  @ApiProperty({
    format: 'email',
    maxLength: 255,
    description: 'Trimmed and lowercased before validation',
  })
  @Transform(({ value }: { value: unknown }) =>
    typeof value === 'string' ? value.trim().toLowerCase() : value,
  )
  @IsEmail()
  @MaxLength(255)
  email!: string;

  @ApiProperty({ enum: [...USER_ROLES] })
  @IsIn(USER_ROLES)
  role!: PublicUser['role'];
}
class Status {
  @ApiProperty({ enum: [...targets] }) @IsIn(targets) status!: Target;
}
function failure(error: unknown): never {
  if (error instanceof ActivationRecipientDenied)
    throw new BadRequestException({
      error: {
        code: 'ACTIVATION_RECIPIENT_DENIED',
        message: 'Recipient is not approved for activation email',
        correlationId: randomUUID(),
      },
    });
  if (error instanceof ActivationDeliveryFailed)
    throw new ServiceUnavailableException({
      error: {
        code: 'ACTIVATION_DELIVERY_FAILED',
        message: 'Activation delivery could not be confirmed',
        correlationId: randomUUID(),
      },
    });
  if (error instanceof Conflict) throw new ConflictException();
  if (error instanceof Denied) throw new ForbiddenException();
  return authFailure(error);
}
@Injectable()
export class ManagementGuard {
  constructor(private readonly authorization: Authorization) {}
  async canActivate(ctx: ExecutionContext) {
    const req = ctx.switchToHttp().getRequest<AuthenticatedRequest>();
    if (req.currentUser.role !== 'ADMINISTRATOR') return false;
    const context = await this.authorization
      .context(principal(req))
      .catch(authFailure);
    return (
      eligibleV1('Identity', context.role, manageUsers) &&
      context.permissions.includes(manageUsers)
    );
  }
}
@ApiResponse({ status: 401, description: 'Invalid session' })
@ApiResponse({
  status: 403,
  description: 'MFA and identity.users.manage required',
})
@ApiResponse({ status: 409, description: 'State or version conflict' })
@ApiResponse({ status: 503, description: 'Dependency unavailable' })
@ApiTags('Account management')
@ApiBearerAuth()
@Controller('api/v1/accounts')
@UseGuards(JwtAuthGuard, ManagementGuard)
export class AccountsController {
  constructor(private readonly accounts: Accounts) {}
  @ApiOkResponse({ type: ManagedGrants }) @Get(':id/review-grants') review(
    @Req() req: AuthenticatedRequest,
    @Param('id', ParseUUIDPipe) id: string,
  ) {
    return this.accounts.review(principal(req), id).catch(failure);
  }
  @ApiResponse({
    status: 400,
    description: 'Invalid scope or unsupported permission',
  })
  @ApiOkResponse({
    type: ManagedGrants,
    description:
      'Replace only explicit Supervisor Review grants at the current authorization version. Each division must belong to its specified estate. Duplicate, ambiguous or stale grants conflict.',
  })
  @Put(':id/review-grants')
  replace(
    @Req() req: AuthenticatedRequest,
    @Param('id', ParseUUIDPipe) id: string,
    @Body() body: GrantSet,
  ) {
    return this.accounts.review(principal(req), id, body).catch(failure);
  }
  @ApiCreatedResponse({
    type: CreationResult,
    description: 'Pending account; activation email accepted for delivery',
  })
  @ApiResponse({
    status: 400,
    description: 'Invalid request or unsupported fields',
  })
  @ApiResponse({ status: 409, description: 'Account email already registered' })
  @Post()
  @UseGuards(ThrottlerGuard)
  @Throttle({ default: { limit: 30, ttl: 60_000 } })
  create(@Req() req: AuthenticatedRequest, @Body() body: CreateAccount) {
    return this.accounts.create(principal(req), body).catch(failure);
  }
  @ApiResponse({
    status: 409,
    description: 'Invalid transition or unresolved activation delivery failure',
  })
  @ApiResponse({ status: 204, description: '' })
  @Post(':id/status')
  @HttpCode(204)
  status(
    @Req() req: AuthenticatedRequest,
    @Param('id', ParseUUIDPipe) id: string,
    @Body() body: Status,
  ) {
    return this.accounts
      .transition(principal(req), id, body.status)
      .catch(failure);
  }
  @Delete(':id/sessions') @HttpCode(204) revoke(
    @Req() req: AuthenticatedRequest,
    @Param('id', ParseUUIDPipe) id: string,
  ) {
    return this.accounts.revoke(principal(req), id).catch(failure);
  }
}
