import {readFile} from 'node:fs/promises';
import {createRequire} from 'node:module';

const requireWranglerDependency = createRequire(import.meta.resolve('wrangler'));
const {build} = requireWranglerDependency('esbuild');
const {Miniflare, Response, convertV4MiniflareOptions} = requireWranglerDependency('miniflare');

export const LocalResponse = Response;
export const identityMigrations = [
  'migrations/0001_identity_users.sql', 'migrations/0002_oidc_core.sql',
  'migrations/0003_identity_methods.sql', 'migrations/0004_rate_limits.sql'
];

const workerBuild = build({
  entryPoints: ['recovered/index.js'],
  bundle: true, format: 'esm', platform: 'browser', write: false
});

export async function applySqlFile(db, path) {
  const sql = await readFile(new URL('../' + path, import.meta.url), 'utf8');
  const statements = sql.replace(/^--.*$/gm, '').trim().split(/;[ \t]*\r?\n(?=(?:CREATE|DROP|UPDATE|INSERT|ALTER)\s|\r?\n|$)/);
  for (const statement of statements) {
    if (statement.trim()) await db.prepare(statement.trim()).run();
  }
}

export async function localWorker(t, {origin, bindings, migrations, outboundService}) {
  const options = {
    script: (await workerBuild).outputFiles[0].text,
    modules: true, compatibilityDate: '2025-01-09', compatibilityFlags: ['nodejs_compat'],
    d1Databases: ['DB'], bindings, outboundService
  };
  const runtime = new Miniflare(convertV4MiniflareOptions?.(options) ?? options);
  t.after(() => runtime.dispose());
  const db = await runtime.getD1Database('DB');
  for (const migration of migrations) await applySqlFile(db, migration);
  return {
    db,
    call: (path, options) => runtime.dispatchFetch(origin + path, {redirect: 'manual', ...options})
  };
}
