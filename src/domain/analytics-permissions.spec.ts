import {
  eligibleV1,
  estateExportRequirements,
  hasExportPrerequisites,
  registry,
} from './permissions';
it('retains 12 definitions, three active and no Analytics role mapping', () => {
  const definitions = Object.values(registry);
  expect(definitions).toHaveLength(12);
  expect(definitions.filter((d) => d.status === 'active')).toHaveLength(3);
  for (const key of estateExportRequirements) {
    expect(registry[key]).toMatchObject({
      owner: 'Analytics',
      role: null,
      status: 'approved',
    });
    expect(eligibleV1('Analytics', 'REPORTING_USER', key)).toBe(false);
    expect(eligibleV1('Review', 'SUPERVISOR', key)).toBe(false);
  }
});
it('requires both Analytics prerequisites from the same snapshot without enabling export', () => {
  for (const key of estateExportRequirements)
    expect(hasExportPrerequisites(new Set([key]))).toBe(false);
  expect(hasExportPrerequisites(new Set(estateExportRequirements))).toBe(true);
  expect(
    eligibleV1('Analytics', 'REPORTING_USER', estateExportRequirements[1]),
  ).toBe(false);
});
