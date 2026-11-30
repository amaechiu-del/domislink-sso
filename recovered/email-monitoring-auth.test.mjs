import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {createEmailMonitoringVerifier} from './email-monitoring-auth.mjs';
const {publicKey,privateKey}=generateKeyPairSync('rsa',{modulusLength:2048});
const key={...publicKey.export({format:'jwk'}),kid:'test'};
const issuer='https://sso.domislink.com',audience='domislink-email';
const claims={iss:issuer,aud:audience,sub:'service:church',client_id:'church',token_use:'service',scope:'email:monitor',iat:1000,exp:1300};
const verify=createEmailMonitoringVerifier({issuer,keys:[key],clock:()=>1100});
const enc=x=>Buffer.from(JSON.stringify(x)).toString('base64url');
function token(p={},h={}){const body=enc({alg:'RS256',kid:'test',...h})+'.'+enc({...claims,...p});return body+'.'+sign('RSA-SHA256',Buffer.from(body),privateKey).toString('base64url');}
test('valid signed service token',async()=>assert.equal((await verify(token(),{audience})).client_id,'church'));
test('reject tampered payload',async()=>{const [h,,s]=token().split('.');await assert.rejects(verify(h+'.'+enc({...claims,client_id:'pay',sub:'service:pay'})+'.'+s,{audience}));});
for(const [name,patch] of Object.entries({issuer:{iss:'https://other.test'},audience:{aud:'domislink-pay'},expired:{exp:1100},future:{iat:1101},lifetime:{exp:1301},scope:{scope:'email:send'},subject:{sub:'service:pay'},user:{token_use:'access'},notBefore:{nbf:1101}}))test('reject '+name,async()=>assert.rejects(verify(token(patch),{audience})));
for(const [name,patch] of Object.entries({algorithm:{alg:'none'},unknownKey:{kid:'unknown'},injectedKey:{jwk:key},remoteKey:{jku:'https://other.test'}}))test('reject '+name,async()=>assert.rejects(verify(token({},patch),{audience})));
