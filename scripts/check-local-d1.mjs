import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  verifyD1Result,
  verifyIntegrity,
  requiredTables
} from './d1-integrity.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));

const wrangler = fileURLToPath(
  new URL('../node_modules/wrangler/bin/wrangler.js', import.meta.url)
);

const state = mkdtempSync(join(tmpdir(), 'domislink-sso-d1-'));

const database = 'domislink-sso-local';

const localArgs = [
  '--local',
  '--config',
  'wrangler.local.jsonc',
  '--persist-to',
  state
];

const env = { ...process.env };

delete env.CLOUDFLARE_API_TOKEN;
delete env.CLOUDFLARE_ACCOUNT_ID;
delete env.CLOUDFLARE_API_KEY;
delete env.CLOUDFLARE_EMAIL;

env.WRANGLER_SEND_METRICS = 'false';
env.CI = 'true';

function run(args, capture = false) {
  return execFileSync(
    process.execPath,
    [wrangler, ...args],
    {
      cwd: root,
      env,
      encoding: 'utf8',
      stdio: capture
        ? ['ignore', 'pipe', 'inherit']
        : ['ignore', 'inherit', 'inherit']
    }
  );
}

function query(sql) {
  return verifyD1Result(JSON.parse(run([
    'd1', 'execute', database,
    ...localArgs,
    '--command', sql,
    '--json'
  ], true)));
}

try {
  run([
    'd1', 'migrations', 'apply',
    database,
    ...localArgs
  ]);

  const result = verifyIntegrity({
    violations: query('PRAGMA foreign_key_check;'),
    tables: query(
      "SELECT name FROM sqlite_master WHERE type='table';"
    ).map(row => row.name),
    migrations: query(
      'SELECT name FROM d1_migrations ORDER BY id;'
    ).map(row => row.name)
  });

  console.log('PASS: zero foreign-key violations');

  for (const table of requiredTables) {
    console.log(`PASS: required table ${table}`);
  }

  console.log(
    `PASS: ${result.appliedMigrations} migrations recorded`
  );

  console.log('ALL LOCAL D1 INTEGRITY CHECKS PASSED');
} finally {
  rmSync(state, {
    recursive: true,
    force: true,
    maxRetries: 5,
    retryDelay: 200
  });

  console.log('PASS: disposable D1 state removed');
}
