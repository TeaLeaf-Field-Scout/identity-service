import { and, asc, count, desc, eq, isNull, sql } from 'drizzle-orm';
import type { Database } from '../database/database.provider';
import { assignments as a, estates, divisions } from '../database/schema';

type Tx = Parameters<Parameters<Database['transaction']>[0]>[0];
type Page = { page: number; pageSize: number; descending?: boolean };
function bounds({ page, pageSize }: Page) {
  if (
    !Number.isSafeInteger(page) ||
    page < 1 ||
    page > 1000000 ||
    !Number.isSafeInteger(pageSize) ||
    pageSize < 1 ||
    pageSize > 100
  )
    throw new RangeError('Invalid page');
  return (page - 1) * pageSize;
}
const location = {
  estateId: estates.id,
  estateCode: estates.code,
  divisionId: divisions.id,
  divisionCode: divisions.code,
};
const matches = and(
  eq(divisions.id, a.divisionId),
  eq(divisions.estateId, a.estateId),
);

// Internal projections only. Callers supply a transaction and an authorized subject.
// Assignment dates describe membership, never permission validity.
export class OrganizationDirectory {
  constructor(private readonly tx: Tx) {}
  current(userId: string) {
    return this.tx
      .selectDistinct(location)
      .from(a)
      .innerJoin(estates, eq(estates.id, a.estateId))
      .innerJoin(divisions, matches)
      .where(
        and(
          eq(a.userId, userId),
          eq(estates.status, 'active'),
          eq(divisions.status, 'active'),
          isNull(a.revokedAt),
        ),
      )
      .orderBy(estates.code, divisions.code);
  }
  history(userId: string, page: Page) {
    return this.tx
      .select({ ...location, createdAt: a.createdAt, revokedAt: a.revokedAt })
      .from(a)
      .innerJoin(estates, eq(estates.id, a.estateId))
      .innerJoin(divisions, matches)
      .where(eq(a.userId, userId))
      .orderBy(desc(a.createdAt), a.id)
      .limit(page.pageSize)
      .offset(bounds(page));
  }
  async catalog(
    query: Page & { search?: string } & (
        { kind: 'estates' } | { kind: 'divisions'; estateId: string }
      ),
  ) {
    const offset = bounds(query);
    const search = query.search?.trim() ?? '';
    if (search.length > 150 || search.includes('\0'))
      throw new RangeError('Invalid code search');
    const table = query.kind === 'estates' ? estates : divisions;
    const where = and(
      query.kind === 'divisions'
        ? eq(divisions.estateId, query.estateId)
        : undefined,
      search ? sql`strpos(lower(${table.code}),lower(${search}))>0` : undefined,
    );
    const [{ total }] = await this.tx
      .select({ total: count() })
      .from(table)
      .where(where);
    const items = await this.tx
      .select({ id: table.id, code: table.code })
      .from(table)
      .where(where)
      .orderBy((query.descending ? desc : asc)(table.code), table.id)
      .limit(query.pageSize)
      .offset(offset);
    return { total, items };
  }
}
