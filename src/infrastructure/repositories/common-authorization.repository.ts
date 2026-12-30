import type { Pool, PoolClient } from 'pg';
import type {
  DecisionStore,
  Delegation,
  Snapshot,
  EffectiveGrant,
} from '../../application/use-cases/common-authorization';
import { maxPairs, type Evaluation } from '../../domain/evaluation';

// One MVCC statement binds current session, permissions and catalog mappings.
// LIMIT + 1 signals overflow. Ambiguous grants never produce a partial allow.
export const evaluationSql = `
SELECT u.id AS "userId", s.id AS "sessionId", u.role,
 u.company_user_id AS "companyUserId", u.authorization_version AS "authorizationVersion",
 s.expires_at AS "expiresAt", f.version AS "factorVersion", matched.*
FROM public.identity_sessions s
JOIN public.users u ON u.id=s.user_id AND u.is_active
 AND u.authorization_version=s.authorization_version AND u.role=s.role
LEFT JOIN public.user_mfa_totp f ON f.user_id=u.id AND f.encrypted_secret IS NOT NULL
LEFT JOIN LATERAL (
 SELECT e.id AS "estateId",d.id AS "divisionId",e.code AS "estateCode",d.code AS "divisionCode",
 g.permission,g.expires_at AS "grantExpiry",g.revoked_at AS "revokedAt"
 FROM jsonb_to_recordset($3::jsonb) AS p("estateId" text,"divisionId" text)
 JOIN public.estates e ON e.status='active' AND e.code=p."estateId"
 JOIN public.divisions d ON d.status='active' AND d.estate_id=e.id AND d.code=p."divisionId"
 JOIN public.organizational_assignments a ON a.user_id=u.id
 AND a.estate_id=e.id AND a.division_id=d.id AND a.revoked_at IS NULL
 JOIN public.scoped_grants g ON g.assignment_id=a.id AND g.permission=$4
 AND g.revoked_at IS NULL AND (g.expires_at IS NULL OR g.expires_at>statement_timestamp())
 LIMIT $5
) matched ON true
WHERE s.user_id=$1 AND s.id=$2 AND s.revoked_at IS NULL AND s.expires_at>statement_timestamp()`;
type Row = Omit<Snapshot, 'grants'> &
  Omit<EffectiveGrant, 'expiresAt'> & { grantExpiry: Date | null };
export function evaluationParams(user: Delegation, query: Evaluation) {
  return [
    user.id,
    user.sessionId,
    JSON.stringify(query.pairs),
    query.permission,
    maxPairs + 1,
  ];
}
export class CommonAuthorizationRepository implements DecisionStore {
  constructor(
    private readonly db: Pick<PoolClient, 'query'> | Pick<Pool, 'query'>,
  ) {}
  async current(user: Delegation, query: Evaluation): Promise<Snapshot | null> {
    const { rows } = await this.db.query<Row>(
      evaluationSql,
      evaluationParams(user, query),
    );
    if (!rows.length) return null;
    const {
      userId,
      sessionId,
      role,
      companyUserId,
      authorizationVersion,
      expiresAt,
      factorVersion,
    } = rows[0];
    const grants = rows
      .filter((r) => r.permission !== null)
      .map((r) => ({
        permission: r.permission,
        estateId: r.estateId,
        divisionId: r.divisionId,
        estateCode: r.estateCode,
        divisionCode: r.divisionCode,
        expiresAt: r.grantExpiry,
        revokedAt: r.revokedAt,
      }));
    return {
      userId,
      sessionId,
      role,
      companyUserId,
      authorizationVersion,
      expiresAt,
      factorVersion,
      grants,
    };
  }
}
