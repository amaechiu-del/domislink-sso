import {test} from 'node:test';
import assert from 'node:assert/strict';
import {issuePayServiceToken} from './pay-service-token.mjs';
for(const key of ['client_id','client_secret','scope','audience','grant_type']){
 test('duplicate '+key+' rejected before signing',async()=>{
 const secret='x'.repeat(48);
 const form=new URLSearchParams({client_id:'domislink-ai-business',client_secret:secret,scope:'pay:lifecycle',audience:'domislink-pay',grant_type:'client_credentials'});
 form.append(key,form.get(key));
 const r=await issuePayServiceToken({PAY_SERVICE_TOKENS_ENABLED:'true',PAY_SERVICE_CLIENT_ID:'domislink-ai-business',PAY_SERVICE_CLIENT_SECRET:secret},form,()=>{throw Error('must not sign');});
 assert.equal(r.status,400);assert.equal(r.body.error,'invalid_request');
 });
}
