import type { User } from '../entities/user.entity';

export const USER_REPOSITORY = Symbol('USER_REPOSITORY');

export interface UserRepository {
  findByCompanyUserId(companyUserId: string): Promise<User | undefined>;
  findById(id: string): Promise<User | undefined>;
}
