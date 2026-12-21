import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import vm from "node:vm";
import {stagingAcademyCandidate,createStagingUserinfoVerifier,STAGING_ISSUER,STAGING_IDENTITY_MODE} from "../sdk/academy-staging-userinfo.mjs";
const application="high-school",candidate=stagingAcademyCandidate(application);
const config={application,issuer:STAGING_ISSUER,clientId:candidate.clientId,origin:candidate.origin,mode:STAGING_IDENTITY_MODE,enabled:"true"};
const token="A".repeat(43);
test("exact staging endpoint, bounded response, no roles or tenant trusted",async()=>{
 const verify=createStagingUserinfoVerifier({...config,fetcher:async(url,options)=>{
  assert.equal(url,STAGING_ISSUER+"/oauth/userinfo");assert.equal(options.redirect,"error");assert.equal(options.credentials,"omit");assert.equal(options.headers.Authorization,"Bearer "+token);
  return Response.json({sub:"subject",aud:candidate.clientId,tenant:"foreign",roles:["admin"],email:"ignored"});
 }});
 assert.deepEqual(await verify(token),{issuer:STAGING_ISSUER,clientId:candidate.clientId,subject:"subject"});
});
test("wrong issuer, origin, client and absent opt-in reject before network",()=>{
 for(const patch of [{issuer:"https://sso.domislink.com"},{origin:"https://highschool.domislink.com"},{clientId:"domislink-aviation-academy-staging"},{mode:"jwt"},{enabled:"false"}])
  assert.throws(()=>createStagingUserinfoVerifier({...config,...patch,fetcher:()=>assert.fail()}),{status:503});
});
test("JWT / malformed token never reaches userinfo",async()=>{
 const verify=createStagingUserinfoVerifier({...config,fetcher:()=>assert.fail()});
 for(const t of ["a.b.c","",token+" ",null])await assert.rejects(verify(t),{status:401});
});
test("client audience, exact subject and revoked token gates",async()=>{
 for(const response of [Response.json({sub:"user",aud:"other"}),Response.json({sub:"user",aud:[candidate.clientId]}),Response.json({sub:" user",aud:candidate.clientId}),new Response("",{status:401}),new Response("",{status:403})])
  await assert.rejects(createStagingUserinfoVerifier({...config,fetcher:async()=>response})(token),{status:401});
});
test("unavailable or oversized responses fail closed without leaking provider details",async()=>{
 for(const response of [new Response("secret",{status:500}),new Response("HTML"),Response.json({sub:"s",aud:candidate.clientId,extra:"x".repeat(9000)}),Response.redirect(STAGING_ISSUER+"/else")])
  await assert.rejects(createStagingUserinfoVerifier({...config,fetcher:async()=>response})(token),{status:503});
});
test("recovered gateway opaque lookup checks expiry revocation active user and bound client",async()=>{
 const source=readFileSync(new URL("../recovered/index.js",import.meta.url),"utf8");
 const start=source.indexOf("async function fetchCurrentUser("),end=source.indexOf("__name(fetchCurrentUser",start);
 assert.ok(start>=0&&end>start);
 let query,argument;
 const lookup=vm.runInNewContext(source.slice(start,end)+"\nfetchCurrentUser",{sha256:async()=> "hashed",Date});
 const result=await lookup(new Request(STAGING_ISSUER+"/oauth/userinfo",{headers:{Authorization:"Bearer "+token}}),{DB:{prepare(sql){query=sql;return {bind(hash){argument=hash;return {first:async()=>({id:"subject",client_id:candidate.clientId,scope:"openid"})}}}}}});
 assert.equal(argument,"hashed");assert.match(query,/t\.revoked_at IS NULL/);assert.match(query,/t\.expires_at>\?/);assert.match(query,/u\.status='active'/);
 assert.equal(result.clientId,candidate.clientId);assert.equal(result.id,"subject");
 assert.ok(source.includes("access_token: apiToken || access"));assert.ok(source.includes("sub: user.id, aud: user.clientId"));
});
