import test from 'node:test';
import assert from 'node:assert/strict';
import {checkDigitalIdHosted} from '../scripts/check-digital-id-hosted.mjs';
const issuer='https://sso-staging.domislink.com';
const json=(body,status=200)=>Response.json(body,{status});
function fixture(override={}){
 const calls=[];
 const request=async(url,options)=>{
  calls.push({url,options});const path=new URL(url).pathname;
  if(override[path])return override[path]();
  if(path==='/health')return json({ok:true,service:'domislink-universal-sso',issuer});
  if(path==='/oauth/jwks')return json({keys:[{kty:'RSA',kid:'fixture',n:'public',e:'AQAB'}]});
  if(path==='/account')return new Response('<a href="/digital-id">Manage my ID</a>',{headers:{'Content-Type':'text/html'}});
  if(path==='/digital-id')return new Response(null,{status:302,headers:{Location:issuer+'/account','Cache-Control':'no-store'}});
  return json({issuer,authorization_endpoint:issuer+'/oauth/authorize',token_endpoint:issuer+'/oauth/token',userinfo_endpoint:issuer+'/oauth/userinfo',jwks_uri:issuer+'/oauth/jwks',revocation_endpoint:issuer+'/oauth/revoke',code_challenge_methods_supported:['S256'],id_token_signing_alg_values_supported:['RS256']});
 };return {request,calls};
}
test('checks exact public contract without following redirects, sending credentials or claiming release',async()=>{
 const f=fixture(),result=await checkDigitalIdHosted(issuer,f);
 assert.equal(result.public_readiness,'passed');assert.equal(result.checks.length,5);
 assert.equal(result.authenticated_acceptance,'not_tested');assert.equal(result.database_binding,'not_verified');assert.equal(result.private_city_rpc,'not_tested');assert.equal(result.deployment_authorized,false);
 assert.ok(f.calls.every(({url,options})=>url.startsWith(issuer+'/')&&options.method==='GET'&&options.redirect==='manual'&&options.credentials==='omit'&&!options.headers.Authorization&&!options.headers.Cookie));
});
test('healthy SSO with Digital ID disabled remains not verified',async()=>{
 const result=await checkDigitalIdHosted(issuer,fixture({'/digital-id':()=>json({error:'not_found'},404),'/account':()=>new Response('<html>Account</html>',{headers:{'Content-Type':'text/html'}})}));
 assert.equal(result.checks[0].pass,true);assert.equal(result.public_readiness,'not_verified');assert.equal(result.checks.at(-1).status,404);
});
test('rejects wrong issuer, external redirect, public identity response, private/JWKS fields and oversized HTML',async()=>{
 for(const [path,make] of [
  ['/.well-known/openid-configuration',()=>json({issuer:'https://other.invalid'})],
  ['/digital-id',()=>new Response(null,{status:302,headers:{Location:'https://other.invalid/account','Cache-Control':'no-store'}})],
  ['/digital-id',()=>json({registered:true})],
  ['/digital-id',()=>new Response(null,{status:302,headers:{Location:issuer+'/account'}})],
  ['/oauth/jwks',()=>json({keys:[{kty:'RSA',kid:'fixture',n:'public',e:'AQAB',d:'PRIVATE'}]})],
  ['/account',()=>new Response('<a href="/digital-id">manage</a>'+'x'.repeat(270000),{headers:{'Content-Type':'text/html'}})]
 ]){const r=await checkDigitalIdHosted(issuer,fixture({[path]:make}));assert.equal(r.public_readiness,'not_verified');assert.ok(!JSON.stringify(r).includes('PRIVATE'))}
});
test('unknown issuer is rejected before requests; network errors fail closed',async()=>{
 const f=fixture();await assert.rejects(checkDigitalIdHosted('https://sso.domislink.com.evil.test',f));assert.equal(f.calls.length,0);
 const r=await checkDigitalIdHosted(issuer,{request:async()=>{throw Error('private network detail')}});assert.equal(r.public_readiness,'not_verified');assert.ok(r.checks.every(c=>c.status===null&&!c.pass));assert.ok(!JSON.stringify(r).includes('private network detail'));
});
