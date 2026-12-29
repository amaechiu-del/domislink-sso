import test from 'node:test';
import assert from 'node:assert/strict';
import {generateServiceCredential} from '../lib/service-credentials.mjs';
import {issueServiceToken} from '../lib/service-token.mjs';
test('service tokens are scoped and bounded by credential expiry',async()=>{
 const now=1000000,pepper='ab'.repeat(32),client={enabled:true,clientId:'social',subject:'service-social'};
 const {secret,record}=await generateServiceCredential({clientId:client.clientId,pepper,now,ttlMs:120000});
 let claims;
 const args={client,record,secret,pepper,now,audience:'domislink-communications',scopes:['communications:email:preflight'],grants:[{clientId:'social',audience:'domislink-communications',scope:'communications:email:preflight'}],signAccessToken:async c=>{claims=c;return 'synthetic-token';}};
 const token=await issueServiceToken(args);
 assert.equal(token.expires_in,120);assert.equal(claims.token_use,'service_access');assert.equal(claims.sub,client.subject);
 assert.equal(await issueServiceToken({...args,audience:'pay'}),null);
 assert.equal(await issueServiceToken({...args,secret:'00'.repeat(32)}),null);
 assert.equal(await issueServiceToken({...args,signAccessToken:async()=>{throw Error('unavailable')}}),null);
});
