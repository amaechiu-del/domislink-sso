import {test} from 'node:test';
import assert from 'node:assert/strict';
import {issuePayServiceToken} from './pay-service-token.mjs';
const secret='x'.repeat(48),env={PAY_SERVICE_TOKENS_ENABLED:'true',PAY_SERVICE_CLIENT_ID:'domislink-ai-business',PAY_SERVICE_CLIENT_SECRET:secret};
const form=(over={})=>new URLSearchParams({client_id:'domislink-ai-business',client_secret:secret,scope:'pay:lifecycle',audience:'domislink-pay',...over});
test('disabled, wrong client, wrong secret and excessive scope never sign',async()=>{const sign=()=>{throw Error('unexpected signing')};for(const [e,f,status] of [[{},form(),400],[env,form({client_id:'other'}),401],[env,form({client_secret:'y'.repeat(48)}),401],[env,form({scope:'pay:lifecycle admin'}),400],[env,form({audience:'other'}),400]])assert.equal((await issuePayServiceToken(e,f,sign)).status,status);});
test('valid service grant signs restricted five minute claims',async()=>{const result=await issuePayServiceToken(env,form(),async c=>{assert.equal(c.aud,'domislink-pay');assert.equal(c.token_use,'service');assert.equal(c.scope,'pay:lifecycle');assert.equal(c.exp-c.iat,300);assert.equal(c.sub,'service:domislink-ai-business');return 'synthetic';},1000);assert.equal(result.status,200);assert.equal(result.body.access_token,'synthetic');assert.equal(result.body.refresh_token,undefined);});
