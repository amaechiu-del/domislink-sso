import test from 'node:test';
import assert from 'node:assert/strict';
import {serviceSigner} from '../lib/service-signer.mjs';
test('existing signer receives only bounded service claims',async()=>{
 const env={SSO_ISSUER:'https://sso.domislink.com'};
 const claims={iss:env.SSO_ISSUER,sub:'service-social',client_id:'social',aud:'communications',scope:'email:preflight',iat:100,exp:400,jti:'test',token_use:'service_access'};
 const sign=serviceSigner(env,async(e,c)=>{assert.equal(e,env);assert.deepEqual(c,claims);return 'test-token';});
 assert.equal(await sign({...claims,adstudio_roles:['admin']}),'test-token');
 await assert.rejects(()=>sign({...claims,exp:401}));
 await assert.rejects(()=>sign({...claims,token_use:'id'}));
 await assert.rejects(()=>sign({...claims,iss:'https://other.example'}));
});
