// Offline package smoke check. Does not read process configuration or contact a service.
const assert = require('node:assert/strict');
const spec = require('../identity.openapi.json');
const paths = spec.paths;
const schemas = spec.components.schemas;
assert.ok(schemas.SelfProfile.required.includes('mfaEnrolled'));
assert.equal(schemas.SelfProfile.properties.mfaEnrolled.type, 'boolean');
assert.ok(!schemas.SelfProfile.properties.mfaEnrolled.nullable);
const internal = '/api/v1/internal/authorization/evaluate';
assert.deepEqual(Object.keys(paths).filter(p => p.includes('/internal/')), [internal]);
for (const [method, route] of [
  ['post', internal],
  ...['auth/profile','auth/authorization-context','auth/sessions','accounts','accounts/{id}',
    'accounts/statistics','accounts/{id}/review-grants'].map(p => ['get', '/api/v1/' + p]),
  ['put','/api/v1/accounts/{id}/review-grants'],
]) {
  assert.deepEqual(paths[route][method].security, [{bearer: []}], route);
}
assert(paths[internal].post.parameters.some(p =>
  p.in === 'header' && p.name === 'X-Review-Service-Key' && p.required === true));
assert.deepEqual(schemas.Evaluation.properties.permission.enum.sort(),
  ['review.details.read','review.queue.read_scoped']);
for (const [name, fields] of Object.entries({
  Evaluation: 'permission estateId divisionId workspaceEstateId workspaceDivisionId',
  Decision: 'userId sessionId role authorizationVersion expiresAt authenticationMethods allowed permission estateId divisionId',
  SelfProfile: 'companyUserId fullName email role scopes permissions mfaEnrolled',
  DirectoryEntry: 'companyUserId fullName email role id status createdAt',
  AccountStatistics: 'totalUsers activeUsers pendingUsers estateCount divisionCount activeSessions usersByRole',
})) {
  assert.deepEqual(Object.keys(schemas[name].properties).sort(), fields.split(' ').sort(), name);
}
console.log('Verified v1 protected operations, Review caller header, exact evaluator keys and DTO fields.');
