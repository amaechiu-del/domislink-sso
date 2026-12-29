import test from 'node:test';
import assert from 'node:assert/strict';
import {routeServiceGateway} from '../lib/service-gateway-route.mjs';
test('service route preserves existing routes and rejects unsafe activation',async()=>{
 const req=(origin='https://sso.domislink.com',path='/oauth/service-token')=>new Request(origin+path,{method:'POST'});
 const env={SERVICE_AUTH_ENABLED:'true',SERVICE_DB:{},SERVICE_CREDENTIAL_PEPPER:'ab'.repeat(32),SERVICE_RATE_PEPPER:'cd'.repeat(32)};
 const deps={trustedNetwork:'test-network',signAccessToken:async()=> 'synthetic'};
 assert.equal(await routeServiceGateway(req(undefined,'/oauth/token'),env,deps),null);
 for(const [r,e,d] of [[req(),{},deps],[req('https://other.example'),env,deps],[req(),env,{}],[req(),{...env,SERVICE_RATE_PEPPER:env.SERVICE_CREDENTIAL_PEPPER},deps],[req(),{...env,SERVICE_DB:null},deps]]){
 assert.equal((await routeServiceGateway(r,e,d)).status,503);
 }
});
