import type { AccessStore, Principal } from '../ports/access.port';
import { permits, type Pair } from '../../domain/scoped-access';
import { eligibleV1, isReviewKey } from '../../domain/permissions';
import { InvalidCredentialsError } from './login.use-case';
export class Authorization {
  constructor(private readonly access: AccessStore) {}
  async context(principal: Principal) {
    const context = await this.access.context(principal);
    if (
      !context ||
      context.userId !== principal.userId ||
      context.sessionId !== principal.sessionId ||
      !Number.isSafeInteger(context.authorizationVersion) ||
      context.authorizationVersion < 1 ||
      !(context.expiresAt.getTime() > Date.now())
    )
      throw new InvalidCredentialsError();
    return {
      ...context,
      authenticationMethods:
        context.role === 'ADMINISTRATOR' ? ['pwd', 'otp'] : ['pwd'],
      permissions: context.permissions.filter((key) =>
        eligibleV1('Identity', context.role, key),
      ),
      grants: context.grants.filter((grant) =>
        eligibleV1('Review', context.role, grant.permission),
      ),
    };
  }
  async evaluate(
    principal: Principal,
    permission: string,
    resource: Pair,
    workspace: Pair,
  ) {
    const context = await this.context(principal);
    if (
      !isReviewKey(permission) ||
      !eligibleV1('Review', context.role, permission) ||
      !permits(context.grants, permission, resource, [workspace], new Date())
    )
      return;
    return {
      ...principal,
      allowed: true,
      permission,
      role: context.role,
      authenticationMethods: ['pwd'],
      authorizationVersion: context.authorizationVersion,
      expiresAt: context.expiresAt,
      estateId: resource.estateId,
      divisionId: resource.divisionId,
    };
  }
}
