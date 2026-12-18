import {
  type IdentifierDirectory,
  PublicIdentifiers,
  UnresolvedIdentifier,
  subjectV2,
  pairV2,
} from './public-identifiers';

const user = { id: 'private-user', companyUserId: 'USR-1234567890' };
const pair = {
  estateId: 'private-estate',
  divisionId: 'private-division',
  estateCode: 'EST-A',
  divisionCode: 'DIV-9',
};
const directory: IdentifierDirectory = {
  usersBy: async () => [user],
  estatesBy: async () => [{ id: pair.estateId, code: pair.estateCode }],
  pairsBy: async () => [pair],
};
const ids = new PublicIdentifiers(directory);
it('resolves only exact business identifiers independently of width', async () => {
  expect(await ids.userId(user.companyUserId)).toBe(user.id);
  expect(await ids.estateId('EST-A')).toBe(pair.estateId);
  expect(await ids.scope('EST-A', 'DIV-9')).toEqual({
    estateId: pair.estateId,
    divisionId: pair.divisionId,
  });
  await expect(ids.scope('EST-B', 'DIV-9')).rejects.toThrow(
    UnresolvedIdentifier,
  );
  await expect(ids.userId('USR-unknown')).rejects.toThrow(UnresolvedIdentifier);
});
it('fails closed on duplicate or absent matches', async () => {
  for (const count of [0, 2]) {
    const ambiguous = new PublicIdentifiers({
      usersBy: async () => Array.from({ length: count }, () => user),
      estatesBy: async () =>
        Array.from({ length: count }, () => ({
          id: pair.estateId,
          code: pair.estateCode,
        })),
      pairsBy: async () => Array.from({ length: count }, () => pair),
    });
    await expect(ambiguous.userId(user.companyUserId)).rejects.toThrow(
      UnresolvedIdentifier,
    );
    await expect(ambiguous.estateId('EST-A')).rejects.toThrow(
      UnresolvedIdentifier,
    );
    await expect(ambiguous.scope('EST-A', 'DIV-9')).rejects.toThrow(
      UnresolvedIdentifier,
    );
  }
});
it('rejects malformed, raw persistence and wrong namespace inputs before lookup', async () => {
  const bad = jest.fn();
  const resolver = new PublicIdentifiers({
    usersBy: bad,
    estatesBy: bad,
    pairsBy: bad,
  });
  for (const value of [
    null,
    1,
    {},
    ['USR-1'],
    '',
    'USR-',
    'USR-1 ',
    ' USR-1',
    'usr-1',
    'USR-\0',
    'USR-1\n',
    'USR-\ud800',
    '10000000-0000-4000-8000-000000000001',
  ]) {
    await expect(resolver.userId(value)).rejects.toThrow(UnresolvedIdentifier);
  }
  await expect(resolver.estateId('DIV-A')).rejects.toThrow(
    UnresolvedIdentifier,
  );
  await expect(resolver.scope('EST-A', 'EST-B')).rejects.toThrow(
    UnresolvedIdentifier,
  );
  expect(bad).not.toHaveBeenCalled();
});
it('projects only approved public reference fields and fails on legacy values', () => {
  const privateId = '10000000-0000-4000-8000-000000000001';
  const row = {
    ...user,
    ...pair,
    id: privateId,
    sessionId: privateId,
    estateId: privateId,
    divisionId: privateId,
  };
  const subject = subjectV2(row);
  const location = pairV2(row);
  expect(JSON.parse(JSON.stringify({ subject, location }))).toEqual({
    subject: { subject: user.companyUserId },
    location: { estateId: 'EST-A', divisionId: 'DIV-9' },
  });
  expect(Object.isFrozen(location)).toBe(true);
  expect(Object.isFrozen(subject)).toBe(true);
  expect(() => subjectV2({ companyUserId: privateId })).toThrow(
    UnresolvedIdentifier,
  );
  expect(() =>
    pairV2({ estateCode: 'EST-A', divisionCode: privateId }),
  ).toThrow(UnresolvedIdentifier);
});
