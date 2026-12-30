import {
  Body,
  Controller,
  Get,
  Param,
  Post,
  Put,
  Query,
  Req,
  UseGuards,
  ParseUUIDPipe,
  NotFoundException,
} from '@nestjs/common';
import {
  ApiBearerAuth,
  ApiProperty,
  ApiPropertyOptional,
  ApiOkResponse,
  ApiCreatedResponse,
  ApiResponse,
  IntersectionType,
} from '@nestjs/swagger';
import {
  IsIn,
  IsOptional,
  Matches,
  MaxLength,
  Min,
  Max,
  IsInt,
  IsUUID,
  IsArray,
  ValidateNested,
  ArrayMaxSize,
  IsDefined,
  IsObject,
  IsISO8601,
} from 'class-validator';
import { Type, Transform } from 'class-transformer';
import { WorkspaceOperations, Version, trim } from './workspace.controller';
import { ManagementGuard } from './accounts.controller';
import {
  JwtAuthGuard,
  type AuthenticatedRequest as ReqUser,
} from '../guards/jwt-auth.guard';
import { USER_ROLES } from '../../domain/entities/user.entity';
import {
  administrationKeys,
  manageUsers,
  reviewKeys,
} from '../../domain/permissions';

class Page {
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
}
class Search extends Page {
  @ApiPropertyOptional({ maxLength: 150 })
  @IsOptional()
  @Transform(trim)
  @Matches(/^[^\p{Cc}]*$/u)
  @MaxLength(150)
  search?: string;
}
class CatalogQuery extends Search {
  @ApiPropertyOptional({ enum: ['active', 'inactive'] })
  @IsOptional()
  @IsIn(['active', 'inactive'])
  status?: string;
  @ApiPropertyOptional({ enum: ['name', 'code'] })
  @IsOptional()
  @IsIn(['name', 'code'])
  sort?: string;
  @ApiPropertyOptional({ enum: ['asc', 'desc'] })
  @IsOptional()
  @IsIn(['asc', 'desc'])
  direction?: string;
}
class DivisionQuery extends CatalogQuery {
  @ApiPropertyOptional({ format: 'uuid' })
  @IsOptional()
  @IsUUID()
  estateId?: string;
}
class Reason {
  @ApiProperty({ maxLength: 500 })
  @Transform(trim)
  @Matches(/^[^\p{Cc}]+$/u)
  @MaxLength(500)
  reason!: string;
}
class LocationInput extends Reason {
  @ApiProperty({ maxLength: 150 })
  @Transform(trim)
  @Matches(/^[^\p{Cc}]+$/u)
  @MaxLength(150)
  name!: string;
  @ApiProperty({ enum: ['active', 'inactive'] })
  @IsIn(['active', 'inactive'])
  status!: string;
}
class EstateInput extends LocationInput {
  @ApiProperty({ maxLength: 100 })
  @Transform(trim)
  @Matches(/^[^\p{Cc}]+$/u)
  @MaxLength(100)
  region!: string;
}
class EstateEdit extends IntersectionType(EstateInput, Version) {}
class DivisionEdit extends IntersectionType(LocationInput, Version) {}
class DivisionInput extends LocationInput {
  @ApiProperty({ format: 'uuid' }) @IsUUID() estateId!: string;
}
class LocationResult extends Version {
  @ApiProperty({ format: 'uuid' }) id!: string;
  @ApiProperty() code!: string;
  @ApiProperty({ type: String, nullable: true }) name!: string | null;
  @ApiProperty({ enum: ['active', 'inactive'] }) status!: string;
  @ApiProperty({ format: 'date-time' }) createdAt!: string;
}
class EstateResult extends LocationResult {
  @ApiProperty({ type: String, nullable: true }) region!: string | null;
  @ApiProperty() divisionCount!: number;
}
class DivisionResult extends LocationResult {
  @ApiProperty({ format: 'uuid' }) estateId!: string;
}
class ScopePair {
  @ApiProperty({ format: 'uuid' }) @IsUUID() estateId!: string;
  @ApiProperty({ format: 'uuid' }) @IsUUID() divisionId!: string;
}
class AssignmentResult extends ScopePair {
  @ApiProperty() estateCode!: string;
  @ApiProperty() divisionCode!: string;
}
class MembershipHistory {
  @ApiProperty() estateCode!: string;
  @ApiProperty() divisionCode!: string;
  @ApiProperty({ format: 'date-time' }) assignedAt!: string;
  @ApiProperty({ type: String, nullable: true, format: 'date-time' })
  revokedAt!: string | null;
}
class Assignments extends Version {
  @ApiProperty({ type: [AssignmentResult] }) pairs!: AssignmentResult[];
}
class Change extends IntersectionType(Reason, Version) {}
class AssignmentInput extends Change {
  @ApiProperty({ type: [ScopePair], maxItems: 100 })
  @IsArray()
  @ArrayMaxSize(100)
  @IsObject({ each: true })
  @ValidateNested({ each: true })
  @Type(() => ScopePair)
  pairs!: ScopePair[];
}
class StaffInput extends Change {
  @ApiProperty({ maxLength: 64 })
  @Transform(trim)
  @Matches(/^[A-Za-z0-9_-]{1,64}$/)
  employeeId!: string;
}
class StaffResult extends Version {
  @ApiProperty({ type: String, nullable: true }) employeeId!: string | null;
}
class RoleInput extends Change {
  @ApiProperty({ enum: [...USER_ROLES] }) @IsIn(USER_ROLES) role!: string;
}
class RoleResult extends Version {
  @ApiProperty({ enum: [...USER_ROLES] }) role!: string;
}
class RoleInfo {
  @ApiProperty() role!: string;
  @ApiProperty() application!: string;
  @ApiProperty() mfaRequired!: boolean;
  @ApiProperty({ type: [String] }) eligiblePermissions!: string[];
}
class Display {
  @ApiProperty({ enum: ['en', 'si', 'ta'] })
  @IsIn(['en', 'si', 'ta'])
  defaultLanguage!: string;
  @ApiProperty({ enum: ['Asia/Colombo', 'UTC'] })
  @IsIn(['Asia/Colombo', 'UTC'])
  timeZone!: string;
  @ApiProperty({ enum: ['DD MMM YYYY', 'YYYY-MM-DD', 'DD/MM/YYYY'] })
  @IsIn(['DD MMM YYYY', 'YYYY-MM-DD', 'DD/MM/YYYY'])
  dateFormat!: string;
}
class SettingChange extends Reason {
  @ApiProperty({ minimum: 0 })
  @IsInt()
  @Min(0)
  @Max(2147483646)
  version!: number;
}
class Draft extends SettingChange {
  @ApiProperty({ type: Display })
  @IsDefined()
  @IsObject()
  @ValidateNested()
  @Type(() => Display)
  document!: Display;
}
class Publish extends SettingChange {
  @ApiProperty({ format: 'uuid' }) @IsUUID() draftId!: string;
}
class Saved extends Version {
  @ApiProperty() id!: string;
  @ApiProperty() state!: string;
}
class Revision extends IntersectionType(Display, Saved) {
  @ApiProperty({ format: 'date-time' }) createdAt!: string;
}
class Settings {
  @ApiProperty() version!: number;
  @ApiProperty({ type: Revision, nullable: true }) draft!: Revision | null;
  @ApiProperty({ type: Revision, nullable: true }) published!: Revision | null;
}
class AuditQuery extends Search {
  @ApiPropertyOptional()
  @IsOptional()
  @Matches(/^[a-z_]{1,80}$/)
  event?: string;
  @ApiPropertyOptional()
  @IsOptional()
  @Matches(/^USR-[0-9]{3,20}$/)
  actor?: string;
  @ApiPropertyOptional()
  @IsOptional()
  @Matches(/^USR-[0-9]{3,20}$/)
  target?: string;
  @ApiPropertyOptional({ format: 'date-time' })
  @IsOptional()
  @IsISO8601({ strict: true })
  @Matches(/Z$/)
  since?: string;
  @ApiPropertyOptional({ format: 'date-time' })
  @IsOptional()
  @IsISO8601({ strict: true })
  @Matches(/Z$/)
  until?: string;
}
class AuditLine {
  @ApiProperty({ format: 'date-time' }) occurredAt!: string;
  @ApiProperty() event!: string;
  @ApiProperty({ type: String, nullable: true }) actor!: string | null;
  @ApiProperty({ type: String, nullable: true }) target!: string | null;
  @ApiProperty({ enum: ['management', 'identity', 'operator'] })
  source!: 'management' | 'identity' | 'operator';
  @ApiProperty({ enum: ['account', 'operator', 'unknown'] })
  actorType!: 'account' | 'operator' | 'unknown';
  @ApiProperty({ type: String, nullable: true }) permission!: string | null;
  @ApiProperty({ type: String, nullable: true }) ticket!: string | null;
  @ApiProperty({ type: String, nullable: true }) reason!: string | null;
}
class EstateResultPage {
  @ApiProperty() total!: number;
  @ApiProperty({ type: [EstateResult] }) items!: EstateResult[];
}
class DivisionResultPage {
  @ApiProperty() total!: number;
  @ApiProperty({ type: [DivisionResult] }) items!: DivisionResult[];
}
class MembershipHistoryPage {
  @ApiProperty() total!: number;
  @ApiProperty({ type: [MembershipHistory] }) items!: MembershipHistory[];
}
class AssignedPermission {
  @ApiProperty() permission!: string;
  @ApiProperty({ type: String, nullable: true }) estateCode!: string | null;
  @ApiProperty({ type: String, nullable: true }) divisionCode!: string | null;
  @ApiProperty({
    description:
      'Grant valid for the account and scope. Authentication and session controls still apply.',
  })
  effective!: boolean;
}
class RevisionPage {
  @ApiProperty() total!: number;
  @ApiProperty({ type: [Revision] }) items!: Revision[];
}
class AuditLinePage {
  @ApiProperty() total!: number;
  @ApiProperty({ type: [AuditLine] }) items!: AuditLine[];
}
@ApiBearerAuth()
@ApiResponse({ status: 400, description: 'Invalid request' })
@ApiResponse({ status: 401, description: 'Invalid session' })
@ApiResponse({
  status: 403,
  description: 'MFA and explicit management grants required',
})
@ApiResponse({ status: 404, description: 'Missing resource' })
@ApiResponse({
  status: 409,
  description: 'Version, dependency or uniqueness conflict',
})
@ApiResponse({ status: 503, description: 'Dependency unavailable' })
@Controller('api/v1')
@UseGuards(JwtAuthGuard, ManagementGuard)
export class AdministrationController {
  constructor(private readonly service: WorkspaceOperations) {}
  @Get('accounts/:id/permissions')
  @ApiOkResponse({ type: [AssignedPermission] })
  permissions(@Req() r: ReqUser, @Param('id', ParseUUIDPipe) id: string) {
    return this.service.call(r, 'assignedPermissions', { id }, true);
  }
  @Get('roles')
  @ApiOkResponse({ type: [RoleInfo] })
  roles() {
    return USER_ROLES.map((role) => ({
      role,
      application: role === 'FIELD_WORKER' ? 'mobile' : 'web',
      mfaRequired: role === 'ADMINISTRATOR',
      eligiblePermissions:
        role === 'ADMINISTRATOR'
          ? [manageUsers, ...administrationKeys]
          : role === 'SUPERVISOR'
            ? [...reviewKeys]
            : [],
    }));
  }
  @Get('roles/:role')
  @ApiOkResponse({ type: RoleInfo })
  role(@Param('role') key: string) {
    const role = this.roles().find((r) => r.role === key);
    if (!role) throw new NotFoundException();
    return role;
  }
  @Get('estates')
  @ApiOkResponse({ type: EstateResultPage })
  getEstates(@Req() r: ReqUser, @Query() p: CatalogQuery) {
    return this.service.call(r, 'estates', p, true);
  }
  @Get('estates/:id')
  @ApiOkResponse({ type: EstateResult })
  getEstatesId(@Req() r: ReqUser, @Param('id', ParseUUIDPipe) id: string) {
    return this.service.call(r, 'estates', { id }, true);
  }
  @Post('estates')
  @ApiCreatedResponse({ type: EstateResult })
  postEstates(@Req() r: ReqUser, @Body() p: EstateInput) {
    return this.service.call(r, 'estate', p, true);
  }
  @Put('estates/:id')
  @ApiOkResponse({ type: EstateResult })
  putEstatesId(
    @Req() r: ReqUser,
    @Param('id', ParseUUIDPipe) id: string,
    @Body() p: EstateEdit,
  ) {
    return this.service.call(r, 'estate', Object.assign({}, p, { id }), true);
  }
  @Get('divisions')
  @ApiOkResponse({ type: DivisionResultPage })
  getDivisions(@Req() r: ReqUser, @Query() p: DivisionQuery) {
    return this.service.call(r, 'divisions', p, true);
  }
  @Get('divisions/:id')
  @ApiOkResponse({ type: DivisionResult })
  getDivisionsId(@Req() r: ReqUser, @Param('id', ParseUUIDPipe) id: string) {
    return this.service.call(r, 'divisions', { id }, true);
  }
  @Post('divisions')
  @ApiCreatedResponse({ type: DivisionResult })
  postDivisions(@Req() r: ReqUser, @Body() p: DivisionInput) {
    return this.service.call(r, 'division', p, true);
  }
  @Put('divisions/:id')
  @ApiOkResponse({ type: DivisionResult })
  putDivisionsId(
    @Req() r: ReqUser,
    @Param('id', ParseUUIDPipe) id: string,
    @Body() p: DivisionEdit,
  ) {
    return this.service.call(r, 'division', Object.assign({}, p, { id }), true);
  }
  @Get('accounts/:id/assignments')
  @ApiOkResponse({ type: Assignments })
  getAccountsIdAssignments(
    @Req() r: ReqUser,
    @Param('id', ParseUUIDPipe) id: string,
  ) {
    return this.service.call(r, 'assignments', { id }, true);
  }
  @Put('accounts/:id/assignments')
  @ApiOkResponse({ type: Assignments })
  putAccountsIdAssignments(
    @Req() r: ReqUser,
    @Param('id', ParseUUIDPipe) id: string,
    @Body() p: AssignmentInput,
  ) {
    return this.service.call(r, 'replace', Object.assign({}, p, { id }), true);
  }
  @Get('accounts/:id/assignments/history')
  @ApiOkResponse({ type: MembershipHistoryPage })
  getAccountsIdAssignmentsHistory(
    @Req() r: ReqUser,
    @Param('id', ParseUUIDPipe) id: string,
    @Query() p: Page,
  ) {
    return this.service.call(r, 'history', Object.assign({}, p, { id }), true);
  }
  @Get('accounts/:id/staff')
  @ApiOkResponse({ type: StaffResult })
  getAccountsIdStaff(
    @Req() r: ReqUser,
    @Param('id', ParseUUIDPipe) id: string,
  ) {
    return this.service.call(r, 'staffRead', { id }, true);
  }
  @Put('accounts/:id/staff')
  @ApiOkResponse({ type: StaffResult })
  putAccountsIdStaff(
    @Req() r: ReqUser,
    @Param('id', ParseUUIDPipe) id: string,
    @Body() p: StaffInput,
  ) {
    return this.service.call(r, 'staff', Object.assign({}, p, { id }), true);
  }
  @Get('accounts/:id/role')
  @ApiOkResponse({ type: RoleResult })
  getAccountsIdRole(@Req() r: ReqUser, @Param('id', ParseUUIDPipe) id: string) {
    return this.service.call(r, 'roleRead', { id }, true);
  }
  @Put('accounts/:id/role')
  @ApiOkResponse({ type: RoleResult })
  putAccountsIdRole(
    @Req() r: ReqUser,
    @Param('id', ParseUUIDPipe) id: string,
    @Body() p: RoleInput,
  ) {
    return this.service.call(r, 'role', Object.assign({}, p, { id }), true);
  }
  @Get('audit-events')
  @ApiOkResponse({ type: AuditLinePage })
  getAuditEvents(@Req() r: ReqUser, @Query() p: AuditQuery) {
    return this.service.call(r, 'audit', p, true);
  }
  @Get('settings')
  @ApiOkResponse({ type: Settings })
  getSettings(@Req() r: ReqUser) {
    return this.service.call(r, 'settings', {}, true);
  }
  @Get('settings/history')
  @ApiOkResponse({ type: RevisionPage })
  getSettingsHistory(@Req() r: ReqUser, @Query() p: Page) {
    return this.service.call(r, 'versions', p, true);
  }
  @Put('settings/draft')
  @ApiOkResponse({ type: Saved })
  putSettingsDraft(@Req() r: ReqUser, @Body() p: Draft) {
    return this.service.call(r, 'draft', p, true);
  }
  @Post('settings/publish')
  @ApiCreatedResponse({ type: Saved })
  postSettingsPublish(@Req() r: ReqUser, @Body() p: Publish) {
    return this.service.call(r, 'publish', p, true);
  }
}
