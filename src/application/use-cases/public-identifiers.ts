// Identity-only lookup records. Never serialize repository results directly.
export interface IdentifierDirectory {
  usersBy(
    code: string,
  ): Promise<readonly { id: string; companyUserId: string }[]>;
  estatesBy(code: string): Promise<readonly { id: string; code: string }[]>;
  pairsBy(
    estate: string,
    division: string,
  ): Promise<
    readonly {
      estateId: string;
      divisionId: string;
      estateCode: string;
      divisionCode: string;
    }[]
  >;
}

export class UnresolvedIdentifier extends Error {
  constructor() {
    super('Public identifier unavailable');
  }
}

function check(
  value: unknown,
  namespace: 'USR' | 'EST' | 'DIV',
): asserts value is string {
  if (
    typeof value !== 'string' ||
    !value.startsWith(namespace + '-') ||
    value.length <= 4 ||
    /[\s\p{Cc}\p{Cs}]/u.test(value)
  ) {
    throw new UnresolvedIdentifier();
  }
}

function one<T>(rows: readonly T[]): T {
  if (rows.length !== 1) throw new UnresolvedIdentifier();
  return rows[0];
}

// These are output projections, deliberately independent of v1 persistence DTOs.
export type PublicSubjectV2 = Readonly<{ subject: string }>;
export type PublicPairV2 = Readonly<{ estateId: string; divisionId: string }>;

export function subjectV2(row: { companyUserId: string }): PublicSubjectV2 {
  check(row.companyUserId, 'USR');
  return Object.freeze({ subject: row.companyUserId });
}
export function pairV2(row: {
  estateCode: string;
  divisionCode: string;
}): PublicPairV2 {
  check(row.estateCode, 'EST');
  check(row.divisionCode, 'DIV');
  return Object.freeze({
    estateId: row.estateCode,
    divisionId: row.divisionCode,
  });
}

export class PublicIdentifiers {
  constructor(private readonly directory: IdentifierDirectory) {}

  async userId(subject: unknown) {
    check(subject, 'USR');
    const row = one(await this.directory.usersBy(subject));
    if (row.companyUserId !== subject) throw new UnresolvedIdentifier();
    return row.id;
  }
  async estateId(code: unknown) {
    check(code, 'EST');
    const row = one(await this.directory.estatesBy(code));
    if (row.code !== code) throw new UnresolvedIdentifier();
    return row.id;
  }
  async scope(estate: unknown, division: unknown) {
    check(estate, 'EST');
    check(division, 'DIV');
    const row = one(await this.directory.pairsBy(estate, division));
    if (row.estateCode !== estate || row.divisionCode !== division)
      throw new UnresolvedIdentifier();
    return { estateId: row.estateId, divisionId: row.divisionId };
  }
}
