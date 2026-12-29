import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,verify} from 'node:crypto';
import {independentServiceSigner} from '../lib/independent-service-signer.mjs';
test('service signer produces verifiable RS256 signatures and rejects invalid claims',async()=>{
 const {privateKey,publicKey}=generateKeyPairSync('rsa',{modulusLength:2048});
 const pem=privateKey.export({type:'pkcs8',format:'pem'});
 const env={SERVICE_PRIVATE_KEY_PEM:pem,SERVICE_KEY_ID:'service-test'};
 const sign=await independentServiceSigner(env);
 const claims={iss:'https://sso.domislink.com',token_use:'service_access',iat:100,exp:400,sub:'service-test',aud:'communications'};
 const [header,payload,signature]=(await sign(claims)).split('.');
 assert.equal(JSON.parse(Buffer.from(header,'base64url')).kid,'service-test');
 assert.deepEqual(JSON.parse(Buffer.from(payload,'base64url')),claims);
 assert.equal(verify('RSA-SHA256',Buffer.from(header+'.'+payload),publicKey,Buffer.from(signature,'base64url')),true);
 await assert.rejects(sign({...claims,exp:401}));
 await assert.rejects(sign({...claims,token_use:'id_token'}));
 await assert.rejects(independentServiceSigner({...env,OIDC_PRIVATE_KEY_PEM:pem}));
 await assert.rejects(independentServiceSigner({...env,OIDC_KEY_ID:'service-test'}));
});
