import { ApiProperty } from '@nestjs/swagger';
import { USER_ROLES, type PublicUser } from '../../domain/entities/user.entity';

export class PublicUserDto implements PublicUser {
  @ApiProperty({ format: 'uuid' })
  id!: string;

  @ApiProperty({ example: 'USR-900042' })
  companyUserId!: string;

  @ApiProperty({ example: 'Synthetic Example' })
  fullName!: string;

  @ApiProperty({ enum: [...USER_ROLES] })
  role!: PublicUser['role'];
}

export class LoginResponseDto {
  @ApiProperty({ description: 'Signed access token' })
  accessToken!: string;

  @ApiProperty({ enum: ['Bearer'] })
  tokenType!: 'Bearer';

  @ApiProperty({ example: 900, description: 'Lifetime in seconds' })
  expiresIn!: number;

  @ApiProperty({ type: PublicUserDto })
  user!: PublicUserDto;
}
