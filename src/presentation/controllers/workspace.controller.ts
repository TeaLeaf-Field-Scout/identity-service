import {
  Body,
  Param,
  ParseUUIDPipe,
  Controller,
  Get,
  Inject,
  Put,
  Query,
  Req,
  UseGuards,
  HttpException,
  ServiceUnavailableException,
  Injectable,
} from '@nestjs/common';
import {
  ApiBearerAuth,
  ApiProperty,
  ApiPropertyOptional,
  ApiOkResponse,
  ApiResponse,
} from '@nestjs/swagger';
import { Type, Transform } from 'class-transformer';
import {
  IsBoolean,
  IsInt,
  Min,
  Max,
  IsIn,
  IsOptional,
  Matches,
  MaxLength,
} from 'class-validator';
import { sql, DrizzleQueryError } from 'drizzle-orm';
import {
  DATABASE,
  type Database,
} from '../../infrastructure/database/database.provider';
import {
  JwtAuthGuard,
  type AuthenticatedRequest,
} from '../guards/jwt-auth.guard';

export class Version {
  @ApiProperty({ minimum: 1 })
  @IsInt()
  @Min(1)
  @Max(2147483646)
  version!: number;
}
export const trim = ({ value }: { value: unknown }) =>
  typeof value === 'string' ? value.trim().normalize('NFC') : value;
class PersonalInput extends Version {
  @ApiProperty({ maxLength: 150 })
  @Transform(trim)
  @Matches(/^[^\p{Cc}]+$/u)
  @MaxLength(150)
  fullName!: string;
  @ApiProperty({ enum: ['en', 'si', 'ta'] })
  @IsIn(['en', 'si', 'ta'])
  preferredLanguage!: string;
  @ApiPropertyOptional({ type: String, nullable: true })
  @IsOptional()
  @Matches(/^([+]94|0)[0-9]{9}$/)
  phone?: string | null;
}
class PersonalResult extends Version {
  @ApiProperty() fullName!: string;
  @ApiProperty({ type: String, nullable: true }) preferredLanguage!:
    string | null;
  @ApiProperty({ type: String, nullable: true }) phone!: string | null;
}
class Preferences extends Version {
  @ApiProperty() @IsBoolean() reviewEscalations!: boolean;
  @ApiProperty() @IsBoolean() weeklySummary!: boolean;
  @ApiProperty() @IsBoolean() deviceSessionAlerts!: boolean;
}
class HistoryQuery {
  @ApiPropertyOptional({ minimum: 1 })
  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  @Max(1000000)
  page?: number;
  @ApiPropertyOptional({ minimum: 1, maximum: 50 })
  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  @Max(50)
  pageSize?: number;
}
class HistoryMeta {
  @ApiProperty() page!: number;
  @ApiProperty() pageSize!: number;
  @ApiProperty() total!: number;
}
class LoginRecord {
  @ApiProperty({ format: 'date-time' }) signedInAt!: string;
}
class SecurityRecord {
  @ApiProperty({ format: 'date-time' }) occurredAt!: string;
  @ApiProperty() event!: string;
}
class AlertQuery extends HistoryQuery {
  @ApiPropertyOptional({ enum: ['true', 'false'] })
  @IsOptional()
  @IsIn(['true', 'false'])
  unread?: string;
}
class Receipt {
  @ApiProperty({ format: 'uuid' }) id!: string;
  @ApiProperty() read!: boolean;
}
class AlertItem extends Receipt {
  @ApiProperty() event!: string;
  @ApiProperty({ format: 'date-time' }) occurredAt!: string;
}
class AlertPage extends HistoryMeta {
  @ApiProperty() unreadCount!: number;
  @ApiProperty({ type: [AlertItem] }) items!: AlertItem[];
}
class LoginHistory extends HistoryMeta {
  @ApiProperty({ type: [LoginRecord] }) items!: LoginRecord[];
}
class SecurityHistory extends HistoryMeta {
  @ApiProperty({ type: [SecurityRecord] }) items!: SecurityRecord[];
}
@Injectable()
export class WorkspaceOperations {
  constructor(@Inject(DATABASE) private readonly db: Database) {}
  async call(
    req: AuthenticatedRequest,
    op: string,
    data: object | null = null,
    admin = false,
  ) {
    try {
      const fn = ['alerts', 'markRead', 'assignedPermissions'].includes(op)
        ? sql.raw('public.identity_inbox')
        : admin
          ? sql.raw('public.admin_operation')
          : sql.raw('public.personal_operation');
      const result = await this.db.execute<{ payload: unknown }>(
        sql`select ${fn}(${req.currentUser.id}::uuid,${req.sessionId}::uuid,${op}::text,${data === null ? null : JSON.stringify(data)}::jsonb) as payload`,
      );
      return result.rows[0].payload;
    } catch (error) {
      const cause = error instanceof DrizzleQueryError ? error.cause : error;
      const code = (cause as { code?: string })?.code;
      if (code && /^PT(400|401|403|404|409|503)$/.test(code))
        throw new HttpException(
          'Identity request rejected',
          Number(code.slice(2)),
        );
      if (code && ['23505', '23503', '40001', '40P01'].includes(code))
        throw new HttpException('Conflicting update', 409);
      if (code && ['23514', '22007', '22008', '22003', '22P02'].includes(code))
        throw new HttpException('Invalid input', 400);
      throw new ServiceUnavailableException('Identity operation unavailable');
    }
  }
}
@ApiBearerAuth()
@ApiResponse({ status: 401, description: 'Session unavailable' })
@ApiResponse({ status: 400, description: 'Invalid request' })
@ApiResponse({ status: 409, description: 'Version conflict' })
@ApiResponse({ status: 403, description: 'Not permitted' })
@ApiResponse({ status: 503, description: 'Dependency unavailable' })
@UseGuards(JwtAuthGuard)
@Controller('api/v1/auth')
export class PersonalController {
  constructor(private readonly service: WorkspaceOperations) {}
  @Get('profile/details')
  @ApiOkResponse({ type: PersonalResult })
  details(@Req() r: AuthenticatedRequest) {
    return this.service.call(r, 'profile');
  }
  @Put('profile')
  @ApiOkResponse({ type: PersonalResult })
  edit(@Req() r: AuthenticatedRequest, @Body() p: PersonalInput) {
    return this.service.call(r, 'profile', p);
  }
  @Get('notification-preferences')
  @ApiOkResponse({ type: Preferences })
  preferences(@Req() r: AuthenticatedRequest) {
    return this.service.call(r, 'preferences');
  }
  @Put('notification-preferences')
  @ApiOkResponse({ type: Preferences })
  save(@Req() r: AuthenticatedRequest, @Body() p: Preferences) {
    return this.service.call(r, 'preferences', p);
  }
  @Get('login-history')
  @ApiOkResponse({ type: LoginHistory })
  logins(@Req() r: AuthenticatedRequest, @Query() q: HistoryQuery) {
    return this.service.call(r, 'logins', q);
  }
  @Get('security-alerts')
  @ApiOkResponse({ type: AlertPage })
  alerts(@Req() r: AuthenticatedRequest, @Query() q: AlertQuery) {
    return this.service.call(r, 'alerts', q);
  }
  @Put('security-alerts/:id/read')
  @ApiResponse({ status: 404, description: 'Alert unavailable' })
  @ApiOkResponse({ type: Receipt })
  read(@Req() r: AuthenticatedRequest, @Param('id', ParseUUIDPipe) id: string) {
    return this.service.call(r, 'markRead', { id });
  }
  @Get('security-history')
  @ApiOkResponse({ type: SecurityHistory })
  activity(@Req() r: AuthenticatedRequest, @Query() q: HistoryQuery) {
    return this.service.call(r, 'security', q);
  }
}
