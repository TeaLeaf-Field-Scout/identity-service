import { transitionAllowed, businessId } from './accounts';
it('protects pending and legacy inactive accounts', () => {
  expect(transitionAllowed(false, 'pending', 'active')).toBe(false);
  expect(transitionAllowed(false, null, 'active')).toBe(false);
  expect(transitionAllowed(true, null, 'suspended')).toBe(true);
  expect(transitionAllowed(false, 'deactivated', 'active')).toBe(true);
});
it('pads sequence values without truncating large numbers', () => {
  expect(businessId('USR', '1')).toBe('USR-001');
  expect(businessId('EST', '1234')).toBe('EST-1234');
  expect(() => businessId('USR', '0')).toThrow();
});
