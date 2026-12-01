import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));

const wrangler = fileURLToPath(
  new URL('../node_modules/wrangler/bin/wrangler.js', import.meta.url)
);

const database = 'domislink-sso-local';

const localArgs = [
  '--local',
  '--config',
  'wrangler.local.jsonc'
];

function run(args, capture = false) {
  return execFileSync(
    process.execPath,
    [wrangler, ...args],
    {
      cwd: root,
      encoding: 'utf8',
      stdio: capture
        ? ['ignore', 'pipe', 'inherit']
        : 'inherit'
    }
  );
}

function query(sql) {
  const result = JSON.parse(run([
    'd1', 'execute', database,
    ...localArgs,
    '--command', sql,
    '--json'
  ], true));

  assert.ok(Array.isArray(result));
  assert.equal(result.length, 1);
  assert.equal(result[0].success, true);
  assert.ok(Array.isArray(result[0].results));

  return result[0].results;
}

run([
  'd1', 'migrations', 'apply',
  database,
  ...localArgs
]);

assert.equal(
  query('PRAGMA foreign_key_check;').length,
  0,
  'Foreign-key integrity violation'
);

console.log('PASS: zero foreign-key violations');

const tables = query(
  "SELECT name FROM sqlite_master WHERE type='table';"
).map(row => row.name);

for (const table of [
  'users',
  'sso_clients',
  'sso_sessions',
  'sso_passkeys',
  'sso_rate_limits',
  'sso_registry_registration_audit'
]) {
  assert.ok(tables.includes(table), `Missing table: ${table}`);
  console.log(`PASS: required table ${table}`);
}

const expectedMigrations = [
  '0001_identity_users.sql',
  '0002_oidc_core.sql',
  '0003_identity_methods.sql',
  '0004_rate_limits.sql',
  '0005_registry_registration_audit.sql'
];

const appliedMigrations = query(
  'SELECT name FROM d1_migrations ORDER BY id;'
).map(row => row.name);

assert.deepEqual(
  appliedMigrations,
  expectedMigrations,
  'Migration ledger mismatch'
);

console.log('PASS: all five required migrations recorded');
console.log('ALL LOCAL D1 INTEGRITY CHECKS PASSED');
