import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {createMonitoringVerifier} from './email-monitoring-rs256.mjs';
const {privateKey,publicKey}=generateKeyPairSync('rsa',{modulusLength:2048});
const jwk={...publicKey.export({format:'jwk'}),kid:'test'};
const issuer='https://sso.domislink.com',audience='domislink-email';
const verify=createMonitoringVerifier({issuer,keys:[jwk],now:()=>1000});
const claims={iss:issuer,aud:audience,token_use:'service',scope:'email:monitor',client_id:'church',sub:'service:church',iat:990,exp:1100};
const enc=x=>Buffer.from(JSON.stringify(x)).toString('base64url');
function token(patch={},header={}){const data=enc({alg:'RS256',kid:'test',...header})+'.'+enc({...claims,...patch});return data+'.'+sign('RSA-SHA256',Buffer.from(data),privateKey).toString('base64url');}
test('valid signed service identity',async()=>assert.equal((await verify(token(),{audience})).client_id,'church'));
test('reject invalid claims',async()=>{for(const patch of [{iss:'https://other.test'},{aud:'other'},{exp:1000},{iat:1001},{exp:1400},{scope:'email:send'},{sub:'service:other'},{token_use:'user'},{nbf:1001}])await assert.rejects(verify(token(patch),{audience}));});
test('reject tampering and unsupported headers',async()=>{const [h,p,s]=token().split('.');await assert.rejects(verify(h+'.'+enc({...claims,client_id:'other'})+'.'+s,{audience}));for(const header of [{alg:'none'},{kid:'unknown'},{crit:['x']}])await assert.rejects(verify(token({},header),{audience}));});
