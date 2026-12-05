import test from 'node:test';
import assert from 'node:assert/strict';
import {registryRole, registryStagingContract} from '../recovered/registry-admin.mjs';

const staging = {
  DEPLOYMENT_ENV: 'staging',
  SSO_ISSUER: 'https://domislink-sso-registry-staging.example.workers.dev',
  REGISTRY_OIDC_CLIENT_ID: 'dl_registry',
  REGISTRY_OIDC_REDIRECT_URI: 'https://domislink-onelink-staging.example.workers.dev/api/auth/callback'
};

test('Registry binds the client and callback to the same staging account', () => {
  assert.deepEqual(registryStagingContract(staging), {
    clientId: staging.REGISTRY_OIDC_CLIENT_ID, redirectUri: staging.REGISTRY_OIDC_REDIRECT_URI
  });
  for (const overrides of [
    {DEPLOYMENT_ENV: 'production'},
    {SSO_ISSUER: 'https://sso.domislink.com'},
    {REGISTRY_OIDC_CLIENT_ID: 'REPLACE_WITH_STAGING_CLIENT_ID'},
    {REGISTRY_OIDC_REDIRECT_URI: staging.REGISTRY_OIDC_REDIRECT_URI.replace('.example.', '.other.')},
    {REGISTRY_OIDC_REDIRECT_URI: staging.REGISTRY_OIDC_REDIRECT_URI + '#fragment'}
  ]) assert.equal(registryStagingContract({...staging, ...overrides}), null);
});

test('Registry role grants require explicit valid subjects and roles', () => {
  assert.equal(registryRole('reader', '{"reader":"reader"}'), 'reader');
  assert.equal(registryRole('admin', '{"admin":"admin"}'), 'admin');
  for (const grants of ['{}', '{', '[]', '{"alice":"owner"}', 'null']) {
    assert.equal(registryRole('alice', grants), null);
  }
  assert.equal(registryRole('toString', '{"admin":"admin"}'), null);
});
