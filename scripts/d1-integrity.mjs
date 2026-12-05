import assert from 'node:assert/strict';

export const requiredTables = Object.freeze([
  'users',
  'sso_clients',
  'sso_sessions',
  'sso_passkeys',
  'sso_rate_limits',
  'sso_registry_registration_audit',
  'sso_confidential_clients',
  'sso_engineering_runners',
  'sso_service_principals',
  'sso_service_grants',
  'sso_service_issuance',
  'central_email_requests',
  'central_email_receipts',
  'central_email_provider_events'
]);

export const expectedMigrations = Object.freeze([
  '0001_identity_users.sql',
  '0002_oidc_core.sql',
  '0003_identity_methods.sql',
  '0004_rate_limits.sql',
  '0005_registry_registration_audit.sql',
  '0006_confidential_clients.sql',
  '0007_confidential_revocation.sql',
  '0008_enabled_grant_guard.sql',
  '0009_engineering_runners.sql',
  '0010_service_principals.sql',
  '0011_token_families.sql',
  '0012_email_delivery.sql',
  '0013_email_receipts.sql',
  '0014_email_provider_events.sql'
]);

export function verifyD1Result(result) {
  assert.ok(Array.isArray(result), 'Invalid D1 response');
  assert.equal(result.length, 1, 'Unexpected result count');
  assert.equal(result[0].success, true, 'D1 query failed');
  assert.ok(Array.isArray(result[0].results), 'Missing results');

  return result[0].results;
}

export function verifyIntegrity({
  violations,
  tables,
  migrations
}) {
  assert.ok(Array.isArray(violations));
  assert.ok(Array.isArray(tables));
  assert.ok(Array.isArray(migrations));

  assert.equal(
    violations.length,
    0,
    'Foreign-key integrity violation'
  );

  for (const table of requiredTables) {
    assert.ok(
      tables.includes(table),
      `Missing table: ${table}`
    );
  }

  assert.deepEqual(
    migrations,
    expectedMigrations,
    'Migration ledger mismatch'
  );

  return {
    foreignKeyViolations: 0,
    requiredTables: requiredTables.length,
    appliedMigrations: expectedMigrations.length
  };
}
