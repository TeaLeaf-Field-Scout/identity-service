import {
  eligibleV1,
  estateExportRequirements,
  hasExportPrerequisites,
  registry,
} from './permissions';
it('includes five restricted management definitions, eight active and no Analytics role mapping', () => {
  const definitions = Object.values(registry);
  expect(definitions).toHaveLength(17);
  expect(definitions.filter((d) => d.status === 'active')).toHaveLength(8);
  expect(
    definitions
      .filter((d) => d.status === 'active' && d.owner !== 'Identity')
      .map((d) => d.key),
  ).toEqual(['review.queue.read_scoped', 'review.details.read']);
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
