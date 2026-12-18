import { toPublicUser } from '../../domain/entities/user.entity';
import type { UserRepository } from '../../domain/repositories/user.repository';

export class GetCurrentUserUseCase {
  constructor(private readonly users: UserRepository) {}

  async execute(id: string) {
    const user = await this.users.findById(id);
    return user?.isActive ? toPublicUser(user) : undefined;
  }
}
