import { ApiProperty } from '@nestjs/swagger';
import {
  IsNotEmpty,
  IsString,
  Matches,
  MaxLength,
  NotContains,
} from 'class-validator';
import {
  COMPANY_USER_ID_MAX_LENGTH,
  PASSWORD_MAX_LENGTH,
} from '../../application/use-cases/login.use-case';

export class LoginDto {
  @ApiProperty({ example: 'USR-900042', maxLength: COMPANY_USER_ID_MAX_LENGTH })
  @IsString()
  @MaxLength(COMPANY_USER_ID_MAX_LENGTH)
  @Matches(/\S/u)
  @NotContains('\0')
  companyUserId!: string;

  @ApiProperty({
    format: 'password',
    writeOnly: true,
    maxLength: PASSWORD_MAX_LENGTH,
  })
  @IsString()
  @IsNotEmpty()
  @MaxLength(PASSWORD_MAX_LENGTH)
  password!: string;
}
