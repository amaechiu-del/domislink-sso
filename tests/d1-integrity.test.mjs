import test from 'node:test';
import assert from 'node:assert/strict';

import {
  requiredTables,
  expectedMigrations,
  verifyIntegrity,
  verifyD1Result
} from '../scripts/d1-integrity.mjs';

function valid() {
  return {
    violations: [],
    tables: [...requiredTables],
    migrations: [...expectedMigrations]
  };
}

test('accepts complete D1 integrity evidence', () => {
  assert.deepEqual(verifyIntegrity(valid()), {
    foreignKeyViolations: 0,
    requiredTables: requiredTables.length,
    appliedMigrations: expectedMigrations.length
  });
});

test('rejects foreign-key violations', () => {
  const evidence = valid();
  evidence.violations.push({ table: 'sso_sessions' });

  assert.throws(
    () => verifyIntegrity(evidence),
    /Foreign-key integrity violation/
  );
});

for (const table of requiredTables) {
  test(`rejects missing table ${table}`, () => {
    const evidence = valid();

    evidence.tables = evidence.tables.filter(
      value => value !== table
    );

    assert.throws(
      () => verifyIntegrity(evidence),
      /Missing table/
    );
  });
}

test('rejects missing migration', () => {
  const evidence = valid();
  evidence.migrations.pop();

  assert.throws(
    () => verifyIntegrity(evidence),
    /Migration ledger mismatch/
  );
});

test('rejects unexpected migration', () => {
  const evidence = valid();
  evidence.migrations.push('9999_unapproved.sql');

  assert.throws(
    () => verifyIntegrity(evidence),
    /Migration ledger mismatch/
  );
});

test('rejects incorrect migration ordering', () => {
  const evidence = valid();
  evidence.migrations.reverse();

  assert.throws(
    () => verifyIntegrity(evidence),
    /Migration ledger mismatch/
  );
});

test('rejects duplicate migration', () => {
  const evidence = valid();
  evidence.migrations.push(expectedMigrations[0]);

  assert.throws(
    () => verifyIntegrity(evidence),
    /Migration ledger mismatch/
  );
});

test('rejects malformed integrity evidence', () => {
  assert.throws(
    () => verifyIntegrity({
      ...valid(),
      violations: null
    })
  );
});

test('accepts successful D1 query result', () => {
  assert.deepEqual(
    verifyD1Result([{ success: true, results: [] }]),
    []
  );
});

test('rejects unsuccessful D1 query', () => {
  assert.throws(
    () => verifyD1Result([{ success: false, results: [] }]),
    /D1 query failed/
  );
});

test('rejects malformed D1 response', () => {
  assert.throws(() => verifyD1Result(null));
});

test('rejects unexpected D1 result count', () => {
  assert.throws(() => verifyD1Result([]));
});

test('rejects missing query results', () => {
  assert.throws(
    () => verifyD1Result([{ success: true }]),
    /Missing results/
  );
});
