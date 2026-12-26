import { ApiProperty } from '@nestjs/swagger';
import { USER_ROLES } from '../../domain/entities/user.entity';
import { reviewKeys } from '../../domain/permissions';
export class InvitationResult {
  @ApiProperty({ format: 'uuid' }) userId!: string;
  @ApiProperty() companyUserId!: string;
  @ApiProperty() fullName!: string;
  @ApiProperty() requiresMfaEnrollment!: boolean;
}
export class RecoveryResult {
  @ApiProperty() recoveryId!: string;
  @ApiProperty({ format: 'date-time' }) codeExpiresAt!: string;
  @ApiProperty({ type: String, nullable: true }) resendAvailableAt!:
    string | null;
}
export class ResetResult {
  @ApiProperty() resetToken!: string;
  @ApiProperty({ format: 'date-time' }) expiresAt!: string;
}
export class CreationResult {
  @ApiProperty({ format: 'uuid' }) id!: string;
  @ApiProperty() companyUserId!: string;
  @ApiProperty({ enum: ['pending'] }) status!: string;
}
class Scope {
  @ApiProperty({ enum: [...reviewKeys] }) permission!: string;
  @ApiProperty({ format: 'uuid' }) estateId!: string;
  @ApiProperty({ format: 'uuid' }) divisionId!: string;
}
class EffectiveGrant extends Scope {
  @ApiProperty({ type: String, format: 'date-time', nullable: true })
  expiresAt!: string | null;
}
export class ManagedGrants {
  @ApiProperty() version!: number;
  @ApiProperty({ type: [EffectiveGrant] }) grants!: EffectiveGrant[];
}
class IdentityContext {
  @ApiProperty({ format: 'uuid' }) userId!: string;
  @ApiProperty({ format: 'uuid' }) sessionId!: string;
  @ApiProperty({ enum: [...USER_ROLES] }) role!: string;
  @ApiProperty() authorizationVersion!: number;
  @ApiProperty({ format: 'date-time' }) expiresAt!: string;
  @ApiProperty({ type: [String] }) authenticationMethods!: string[];
}
class ContextGrant extends EffectiveGrant {
  @ApiProperty({ type: String, nullable: true }) revokedAt!: null;
}
export class ContextResult extends IdentityContext {
  @ApiProperty({ type: [ContextGrant] }) grants!: ContextGrant[];
  @ApiProperty({ type: [String] }) permissions!: string[];
}
export class Decision extends IdentityContext {
  @ApiProperty() allowed!: boolean;
  @ApiProperty({ enum: [...reviewKeys] }) permission!: string;
  @ApiProperty({ format: 'uuid' }) estateId!: string;
  @ApiProperty({ format: 'uuid' }) divisionId!: string;
}
