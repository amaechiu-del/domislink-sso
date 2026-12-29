import test from 'node:test';
import assert from 'node:assert/strict';
import {verifyServiceToken} from '../lib/service-token-verifier.mjs';
test('cryptographic verification rejects tampering and incorrect claims',async()=>{
 const keys=await crypto.subtle.generateKey({name:'RSASSA-PKCS1-v1_5',modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify']);
 const jwks={keys:[{...await crypto.subtle.exportKey('jwk',keys.publicKey),kid:'test',alg:'RS256',use:'sig'}]};
 const claims={iss:'https://sso.domislink.com',aud:'communications',sub:'service-social',client_id:'social',jti:'id',scope:'email:preflight',token_use:'service_access',iat:100,exp:400};
 const enc=o=>Buffer.from(JSON.stringify(o)).toString('base64url');
 const sign=async c=>{const input=enc({alg:'RS256',kid:'test'})+'.'+enc(c);return input+'.'+Buffer.from(await crypto.subtle.sign('RSASSA-PKCS1-v1_5',keys.privateKey,Buffer.from(input))).toString('base64url');};
 const token=await sign(claims),opts={jwks,audience:'communications',now:200000};
 assert.deepEqual(await verifyServiceToken(token,opts),claims);
 assert.equal(await verifyServiceToken(token,{...opts,audience:'pay'}),null);
 assert.equal(await verifyServiceToken(token,{...opts,now:400000}),null);
 assert.equal(await verifyServiceToken(await sign({...claims,token_use:'id'}),opts),null);
 const [h,p,s]=token.split('.');assert.equal(await verifyServiceToken(h+'.'+enc({...claims,scope:'admin'})+'.'+s,opts),null);
});
