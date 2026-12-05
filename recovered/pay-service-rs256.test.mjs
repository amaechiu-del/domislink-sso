import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,verify} from 'node:crypto';
import {issuePayServiceToken} from './pay-service-token.mjs';
test('restricted service claims survive RS256 verification and reject tampering',async()=>{
 const {privateKey,publicKey}=generateKeyPairSync('rsa',{modulusLength:2048});
 const enc=v=>Buffer.from(JSON.stringify(v)).toString('base64url');
 const secret='x'.repeat(48);
 const result=await issuePayServiceToken({PAY_SERVICE_TOKENS_ENABLED:'true',PAY_SERVICE_CLIENT_ID:'domislink-ai-business',PAY_SERVICE_CLIENT_SECRET:secret},new URLSearchParams({client_id:'domislink-ai-business',client_secret:secret,scope:'pay:lifecycle',audience:'domislink-pay'}),async claims=>{const input=enc({alg:'RS256',typ:'JWT'})+'.'+enc({iss:'https://sso.domislink.com',...claims});return input+'.'+sign('RSA-SHA256',Buffer.from(input),privateKey).toString('base64url');});
 assert.equal(result.status,200);
 const [h,p,s]=result.body.access_token.split('.');
 assert.equal(verify('RSA-SHA256',Buffer.from(h+'.'+p),publicKey,Buffer.from(s,'base64url')),true);
 const claims=JSON.parse(Buffer.from(p,'base64url'));assert.equal(claims.aud,'domislink-pay');assert.equal(claims.scope,'pay:lifecycle');assert.equal(claims.exp-claims.iat,300);
 assert.equal(verify('RSA-SHA256',Buffer.from(h+'.'+enc({...claims,scope:'admin'})),publicKey,Buffer.from(s,'base64url')),false);
});
