import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

const config = JSON.parse(readFileSync(new URL('../wrangler.staging.jsonc', import.meta.url), 'utf8'));
const staging = config.env?.staging;
const worker = 'domislink-sso-registry-staging';
const hostname = worker + '.amaechi-u.workers.dev';
const origin = 'https://' + hostname;

assert.equal(config.account_id, '03713ca2567633c4ab85e5ab8ef47cde');
assert.equal(config.main, 'recovered/index.js');
assert.equal(config.name, undefined);
assert.equal(config.workers_dev, false);
assert.equal(config.preview_urls, false);
assert.deepEqual(Object.keys(config.env), ['staging']);
assert.equal(staging.name, worker);
assert.equal(staging.workers_dev, true);
assert.equal(staging.preview_urls, false);
for (const scope of [config, staging]) {
  for (const key of ['route', 'routes', 'triggers', 'services']) assert.equal(scope[key], undefined);
}
assert.deepEqual(staging.d1_databases, [{
  binding: 'DB',
  database_name: 'domislink-sso-registry-staging-db',
  database_id: 'a9fbade6-42b8-45b8-9afd-0c6558a4261d',
  migrations_dir: 'migrations'
}]);
assert.equal(config.d1_databases, undefined);
assert.equal(staging.vars.WORKER, worker);
assert.equal(staging.vars.APP_ENV, 'staging');
assert.equal(staging.vars.DEPLOYMENT_ENV, 'staging');
assert.equal(staging.vars.APP_ORIGIN, origin);
assert.equal(staging.vars.SSO_ISSUER, origin);
assert.equal(staging.vars.SSO_ALLOWED_ORIGINS, '');
assert.equal(staging.vars.OIDC_KEY_ID, 'domislink-registry-staging');
assert.equal(staging.vars.WEBAUTHN_RP_ID, hostname);
for (const flag of ['STAGING_OTP_DELIVERY_ENABLED', 'CENTRAL_EMAIL_DELIVERY_ENABLED',
  'CENTRAL_EMAIL_MONITORING_ENABLED', 'PAY_SERVICE_TOKENS_ENABLED', 'SERVICE_PRINCIPAL_TOKENS_ENABLED']) {
  assert.equal(staging.vars[flag], 'false');
}
console.log('Verified the existing Registry staging target and isolated D1 binding.');
