import test from 'node:test';
import assert from 'node:assert/strict';
import worker from '../recovered/index.js';
const origin='https://domislink-sso-registry-staging.example.workers.dev';
test('gateway HTTP rejects missing session, origin and intent and production',async()=>{
 const env={DEPLOYMENT_ENV:'staging',APP_ORIGIN:origin,SSO_ISSUER:origin,REGISTRY_OIDC_CLIENT_ID:'dl_registry',REGISTRY_OIDC_REDIRECT_URI:'https://domislink-onelink-staging.example.workers.dev/api/auth/callback',DB:{prepare(){throw new Error('unexpected database access')}}};
 const call=(headers={},overrides={})=>worker.fetch(new Request(origin+'/admin/registry/register',{method:'POST',headers}),{...env,...overrides});
 assert.equal((await call()).status,403);
 assert.equal((await call({Origin:'https://evil.test','X-DomisLink-Intent':'registry'})).status,403);
 assert.equal((await call({Origin:origin})).status,403);
 assert.equal((await call({Origin:origin,'X-DomisLink-Intent':'registry'})).status,401);
 assert.equal((await call({Origin:origin,'X-DomisLink-Intent':'registry'},{DEPLOYMENT_ENV:'production'})).status,403);
});
