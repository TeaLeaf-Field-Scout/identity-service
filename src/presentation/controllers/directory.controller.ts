import { MFA_STORE, type MfaStore } from '../../application/ports/mfa.port';
import { OrganizationDirectory } from '../../infrastructure/repositories/organization-directory';
import {
  Controller,
  Get,
  ForbiddenException,
  Header,
  Inject,
  NotFoundException,
  Param,
  ParseUUIDPipe,
  Query,
  Req,
  UnauthorizedException,
  UseGuards,
} from '@nestjs/common';
import {
  ApiBearerAuth,
  ApiOkResponse,
  ApiProperty,
  ApiPropertyOptional,
} from '@nestjs/swagger';
import {
  IsIn,
  IsUUID,
  IsInt,
  IsOptional,
  IsString,
  Max,
  MaxLength,
  Min,
  NotContains,
} from 'class-validator';
import { Type } from 'class-transformer';
import { and, asc, desc, eq, isNull, sql, count } from 'drizzle-orm';
import {
  DATABASE,
  type Database,
} from '../../infrastructure/database/database.provider';
import {
  users as u,
  estates,
  divisions,
  sessions as s,
} from '../../infrastructure/database/schema';
import { USER_ROLES } from '../../domain/entities/user.entity';
import { Authorization } from '../../application/use-cases/authorization';
import {
  JwtAuthGuard,
  type AuthenticatedRequest,
} from '../guards/jwt-auth.guard';
import { principal } from './access.controller';
import { ManagementGuard } from './accounts.controller';
import { authFailure } from './mfa-errors';

const sorts = [
  'fullName',
  'companyUserId',
  'role',
  'status',
  'createdAt',
] as const;
const statuses = ['active', 'inactive', 'pending', 'suspended', 'deactivated'];
class DirectoryQuery {
  @ApiPropertyOptional({ format: 'uuid' })
  @IsOptional()
  @IsUUID()
  estateId?: string;
  @ApiPropertyOptional({ format: 'uuid' })
  @IsOptional()
  @IsUUID()
  divisionId?: string;
  @ApiPropertyOptional({ minimum: 1, maximum: 1000000 })
  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  @Max(1000000)
  page?: number;
  @ApiPropertyOptional({ minimum: 1, maximum: 100 })
  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  @Max(100)
  pageSize?: number;
  @ApiPropertyOptional({ maxLength: 150 })
  @IsOptional()
  @IsString()
  @NotContains('\x00')
  @MaxLength(150)
  search?: string;
  @ApiPropertyOptional({ enum: [...USER_ROLES] })
  @IsOptional()
  @IsIn(USER_ROLES)
  role?: (typeof USER_ROLES)[number];
  @ApiPropertyOptional({ enum: statuses })
  @IsOptional()
  @IsIn(statuses)
  status?: string;
  @ApiPropertyOptional({ enum: [...sorts] })
  @IsOptional()
  @IsIn(sorts)
  sort?: (typeof sorts)[number];
  @ApiPropertyOptional({ enum: ['asc', 'desc'] })
  @IsOptional()
  @IsIn(['asc', 'desc'])
  direction?: string;
}
class Person {
  @ApiProperty() companyUserId!: string;
  @ApiProperty() fullName!: string;
  @ApiProperty({ type: String, nullable: true }) email!: string | null;
  @ApiProperty({ enum: [...USER_ROLES] }) role!: string;
}
class Pair {
  @ApiProperty() estateCode!: string;
  @ApiProperty() divisionCode!: string;
  @ApiProperty({ type: [String] }) permissions!: string[];
}
class SelfProfile extends Person {
  @ApiProperty() mfaEnrolled!: boolean;
  @ApiProperty({ type: [Pair] }) scopes!: Pair[];
  @ApiProperty({ type: [String] }) permissions!: string[];
}
class DirectoryEntry extends Person {
  @ApiProperty({ format: 'uuid' }) id!: string;
  @ApiProperty({ enum: statuses }) status!: string;
  @ApiProperty({ format: 'date-time' }) createdAt!: Date;
}
class DirectoryPage {
  @ApiProperty({ type: [DirectoryEntry] }) items!: DirectoryEntry[];
  @ApiProperty() total!: number;
}
class RoleCount {
  @ApiProperty({ enum: [...USER_ROLES] }) role!: string;
  @ApiProperty() count!: number;
}
class AccountStatistics {
  @ApiProperty() totalUsers!: number;
  @ApiProperty() activeUsers!: number;
  @ApiProperty() pendingUsers!: number;
  @ApiProperty() estateCount!: number;
  @ApiProperty() divisionCount!: number;
  @ApiProperty() activeSessions!: number;
  @ApiProperty({ type: [RoleCount] }) usersByRole!: RoleCount[];
}
const person = {
  fullName: u.fullName,
  companyUserId: u.companyUserId,
  email: u.email,
  role: u.role,
};
const entry = {
  ...person,
  id: u.id,
  createdAt: u.createdAt,
  status: sql<string>`case when ${u.isActive} then 'active' else coalesce(${u.inactiveReason},'inactive') end`,
};
const snapshot = {
  isolationLevel: 'repeatable read',
  accessMode: 'read only',
} as const;

@Controller('api/v1')
@ApiBearerAuth()
@UseGuards(JwtAuthGuard)
export class DirectoryController {
  constructor(
    @Inject(DATABASE) private readonly db: Database,
    private readonly authorization: Authorization,
    @Inject(MFA_STORE) private readonly mfa: MfaStore,
  ) {}
  @Get('auth/profile')
  @Header('Cache-Control', 'private, no-store')
  @ApiOkResponse({ type: SelfProfile })
  async profile(@Req() req: AuthenticatedRequest) {
    const ctx = await this.authorization
      .context(principal(req))
      .catch(authFailure);
    const factor = await this.mfa.currentVersion(ctx.userId).catch(authFailure);
    return this.db.transaction(async (tx) => {
      const [user] = await tx
        .select(person)
        .from(u)
        .innerJoin(
          s,
          and(
            eq(s.userId, u.id),
            eq(s.id, ctx.sessionId),
            eq(s.role, u.role),
            eq(s.version, u.authorizationVersion),
            isNull(s.revokedAt),
            sql`${s.expiresAt}>clock_timestamp()`,
          ),
        )
        .where(
          and(
            eq(u.id, ctx.userId),
            eq(u.authorizationVersion, ctx.authorizationVersion),
            eq(u.isActive, true),
          ),
        );
      if (!user) throw new UnauthorizedException();
      const rows = await new OrganizationDirectory(tx).current(ctx.userId);
      return {
        ...user,
        mfaEnrolled: factor !== undefined,
        permissions: ctx.permissions,
        scopes: rows.map(
          ({ estateCode, divisionCode, estateId, divisionId }) => ({
            estateCode,
            divisionCode,
            permissions: ctx.grants
              .filter(
                (g) => g.estateId === estateId && g.divisionId === divisionId,
              )
              .map((g) => g.permission),
          }),
        ),
      };
    }, snapshot);
  }
  @Get('accounts')
  @UseGuards(ManagementGuard)
  @Header('Cache-Control', 'private, no-store')
  @ApiOkResponse({ type: DirectoryPage })
  async list(@Query() q: DirectoryQuery, @Req() req: AuthenticatedRequest) {
    if (q.estateId || q.divisionId) {
      const ctx = await this.authorization
        .context(principal(req))
        .catch(authFailure);
      if (!ctx.permissions.includes('identity.organization.manage'))
        throw new ForbiddenException();
    }
    const size = q.pageSize ?? 25;
    const term = q.search?.trim();
    const where = and(
      q.estateId || q.divisionId
        ? sql`exists(select 1 from public.organizational_assignments x
      join public.estates e on e.id=x.estate_id and e.status='active'
      join public.divisions d on d.estate_id=e.id and d.id=x.division_id and d.status='active'
      where x.user_id=${u.id} and x.revoked_at is null
       and (${q.estateId ?? null}::uuid is null or x.estate_id=${q.estateId ?? null}::uuid)
       and (${q.divisionId ?? null}::uuid is null or x.division_id=${q.divisionId ?? null}::uuid))`
        : undefined,
      q.role ? eq(u.role, q.role) : undefined,
      q.status === 'inactive'
        ? eq(u.isActive, false)
        : q.status
          ? eq(entry.status, q.status)
          : undefined,
      term
        ? sql`strpos(lower(concat_ws(' ',${u.fullName},${u.companyUserId},${u.email})),lower(${term}::text))>0`
        : undefined,
    );
    return this.db.transaction(async (tx) => {
      const [{ total }] = await tx
        .select({ total: count() })
        .from(u)
        .where(where);
      const items = await tx
        .select(entry)
        .from(u)
        .where(where)
        .orderBy(
          (q.direction === 'desc' ? desc : asc)(entry[q.sort ?? 'fullName']),
          u.id,
        )
        .limit(size)
        .offset(((q.page ?? 1) - 1) * size);
      return { items, total };
    }, snapshot);
  }
  @Get('accounts/statistics')
  @UseGuards(ManagementGuard)
  @Header('Cache-Control', 'private, no-store')
  @ApiOkResponse({ type: AccountStatistics })
  statistics() {
    return this.db.transaction(async (tx) => {
      const usersByRole = await tx
        .select({ role: u.role, count: count() })
        .from(u)
        .groupBy(u.role)
        .orderBy(u.role);
      const [{ pendingUsers }] = await tx
        .select({ pendingUsers: count() })
        .from(u)
        .where(and(eq(u.isActive, false), eq(u.inactiveReason, 'pending')));
      const [{ activeUsers }] = await tx
        .select({ activeUsers: count() })
        .from(u)
        .where(eq(u.isActive, true));
      const [{ estateCount }] = await tx
        .select({ estateCount: count() })
        .from(estates);
      const [{ divisionCount }] = await tx
        .select({ divisionCount: count() })
        .from(divisions);
      const [{ activeSessions }] = await tx
        .select({ activeSessions: count() })
        .from(s)
        .innerJoin(u, eq(s.userId, u.id))
        .where(
          and(
            eq(s.version, u.authorizationVersion),
            eq(s.role, u.role),
            eq(u.isActive, true),
            isNull(s.revokedAt),
            sql`${s.expiresAt}>now()`,
          ),
        );
      return {
        usersByRole,
        totalUsers: usersByRole.reduce((sum, r) => sum + r.count, 0),
        activeUsers,
        pendingUsers,
        estateCount,
        divisionCount,
        activeSessions,
      };
    }, snapshot);
  }
  @Get('accounts/:id')
  @UseGuards(ManagementGuard)
  @Header('Cache-Control', 'private, no-store')
  @ApiOkResponse({ type: DirectoryEntry })
  async detail(@Param('id', ParseUUIDPipe) id: string) {
    const [item] = await this.db.select(entry).from(u).where(eq(u.id, id));
    if (!item) throw new NotFoundException();
    return item;
  }
}
