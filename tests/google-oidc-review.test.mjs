import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync,sign } from 'node:crypto';
import { beginGoogle,finishGoogle,resolveGoogleSubject } from '../review/google-oidc.mjs';
const {privateKey,publicKey}=generateKeyPairSync('rsa',{modulusLength:2048});
const jwk={...publicKey.export({format:'jwk'}),kid:'fixture',alg:'RS256',use:'sig'};
const now=Date.now(), sec=Math.floor(now/1000);
const config={enabled:true,ssoOrigin:'https://sso-staging.domislink.com',clientId:'fixture-review-client.apps.googleusercontent.com',clientSecret:'fixture-not-a-secret',redirectUri:'https://sso-staging.domislink.com/auth/google/callback'};
const hash=async value=>Buffer.from(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(value))).toString('base64url');
const jwt=(claims, key=privateKey)=>{const base=Buffer.from(JSON.stringify({alg:'RS256',kid:'fixture'})).toString('base64url')+'.'+Buffer.from(JSON.stringify(claims)).toString('base64url');return base+'.'+sign('RSA-SHA256',Buffer.from(base),key).toString('base64url')};
async function fixture({changes={},keys=[jwk],returnPath='/oauth/authorize?client_id=fixture',badSignature=false}={}){
 const rows=new Map(), tx={async create(row){if(rows.has(row.stateHash))return false;rows.set(row.stateHash,row);return true},async consume(state,browser,time){const row=rows.get(state);if(!row||row.browserHash!==browser||row.expiresAt<=time)return null;rows.delete(state);return row}};
 const start=await beginGoogle(config,tx,returnPath,now), params=new URL(start.authorizationUrl).searchParams;
 const state=params.get('state'), nonce=params.get('nonce'), row=rows.get(await hash(state));assert.ok(row);
 assert.equal(await hash(row.verifier),params.get('code_challenge'));assert.equal(params.get('code_challenge_method'),'S256');assert.equal(params.get('client_secret'),null);
 assert.equal(row.browserHash,await hash(start.browser));assert.equal(row.stateHash,await hash(state));
 const claims={iss:'https://accounts.google.com',aud:config.clientId,sub:'immutable-subject',email:'A@example.invalid',email_verified:true,iat:sec,exp:sec+300,nonce,...changes};
 let calls=0;
 const provider=async (url,init)=>{calls++;assert.equal(init.redirect,'error');if(url==='https://oauth2.googleapis.com/token'){assert.equal(init.method,'POST');assert.equal(init.body.get('code_verifier'),row.verifier);assert.equal(init.body.get('redirect_uri'),config.redirectUri);return Response.json({id_token:jwt(claims)+(badSignature?'x':'')})}assert.equal(url,'https://www.googleapis.com/oauth2/v3/certs');return Response.json({keys})};
 const callbackUrl=config.redirectUri+'?state='+state+'&code=fixture-code';return {start,callbackUrl,tx,provider,calls:()=>calls};
}
test('mocked Google OIDC flow binds PKCE, nonce, state and browser; replays fail; immutable identity is resolved without email linking',async()=>{
 const f=await fixture(),args={callbackUrl:f.callbackUrl,browser:f.start.browser};
 await assert.rejects(finishGoogle(config,f.tx,{...args,browser:'A'.repeat(43)},f.provider,now));assert.equal(f.calls(),0);
 const result=await finishGoogle(config,f.tx,args,f.provider,now);assert.equal(f.calls(),2);assert.deepEqual(result.identity,{issuer:'https://accounts.google.com',subject:'immutable-subject',email:'a@example.invalid'});
 assert.equal(result.returnPath,'/oauth/authorize?client_id=fixture');
 await assert.rejects(finishGoogle(config,f.tx,args,f.provider,now));assert.equal(f.calls(),2);
 assert.deepEqual(await resolveGoogleSubject({lookup:async()=>null,emailExists:async()=>true},result.identity),{kind:'explicit-link-required'});
 assert.deepEqual(await resolveGoogleSubject({lookup:async()=>null,emailExists:async()=>false},result.identity),{kind:'provisioning-required'});
 assert.deepEqual(await resolveGoogleSubject({lookup:async()=>({status:'disabled',userStatus:'active',userId:'wrong'}),emailExists:async()=>true},result.identity),{kind:'blocked'});
 assert.deepEqual(await resolveGoogleSubject({lookup:async()=>({status:'active',userStatus:'active',userId:'stable'}),emailExists:async()=>{throw Error('email should not be looked up')}},result.identity),{kind:'mapped',userId:'stable'});
 await assert.rejects(resolveGoogleSubject({lookup:async()=>({status:'active'})},{...result.identity}));
});
test('mocked provider rejects wrong issuer, audience, nonce, expiration, signature, duplicate/private keys or unverified email',async()=>{
 for(const options of [{changes:{iss:'https://foreign.invalid'}},{changes:{aud:'other'}},{changes:{nonce:'wrong'}},{changes:{exp:sec}},{changes:{email_verified:false}},{badSignature:true},{keys:[jwk,jwk]},{keys:[{...jwk,d:'private-not-key'}]}]){
  const f=await fixture(options);await assert.rejects(finishGoogle(config,f.tx,{callbackUrl:f.callbackUrl,browser:f.start.browser},f.provider,now));
 }
});
test('disabled or misconfigured Google flow, unsafe return, duplicated callback state and expiry fail closed',async()=>{
 await assert.rejects(beginGoogle({...config,enabled:false},{create:async()=>true}));await assert.rejects(beginGoogle({...config,redirectUri:'https://foreign.invalid/callback'},{create:async()=>true}));
 const f=await fixture({returnPath:'https://foreign.invalid'});await assert.rejects(finishGoogle(config,f.tx,{callbackUrl:f.callbackUrl+'&state=another',browser:f.start.browser},f.provider,now));assert.equal(f.calls(),0);
 assert.equal((await finishGoogle(config,f.tx,{callbackUrl:f.callbackUrl,browser:f.start.browser},f.provider,now)).returnPath,'/account');
 const expired=await fixture();await assert.rejects(finishGoogle(config,expired.tx,{callbackUrl:expired.callbackUrl,browser:expired.start.browser},expired.provider,now+300001));assert.equal(expired.calls(),0);
});
