import test from "node:test";
import assert from "node:assert/strict";
import {DatabaseSync} from "node:sqlite";
import {beginLogin,consumeCallback} from "../sdk/academy-browser/browser-auth.mjs";
import {saveTransaction,takeTransaction,exchangeCode} from "../sdk/academy-browser/auth-store.mjs";
import {persistSession,readSession,revokeSession,inspectBrowserStorage} from "../sdk/academy-browser/session-store.mjs";
import {verifyIdToken} from "../sdk/academy-browser/oidc.mjs";
import {stagingAcademyCandidate,STAGING_ISSUER} from "../sdk/academy-staging-userinfo.mjs";
const c=stagingAcademyCandidate("high-school");
const config={issuer:STAGING_ISSUER,clientId:c.clientId,audience:c.clientId,redirectUri:c.redirectUri,authorizationEndpoint:STAGING_ISSUER+"/oauth/authorize",tokenEndpoint:STAGING_ISSUER+"/oauth/token",jwksUrl:STAGING_ISSUER+"/oauth/jwks",mode:"staging-opaque-userinfo-v1"};
function fixture({schema=true}={}){
 const sql=new DatabaseSync(":memory:");
 // In-memory fixture mirrors the existing Aviation Academy auth/session contracts.
 // This file is NOT a migration and cannot access any remote DB.
 if(schema)sql.exec("CREATE TABLE auth_transactions(state_hash TEXT PRIMARY KEY,browser_hash TEXT NOT NULL,payload TEXT NOT NULL,expires_at INTEGER NOT NULL); CREATE TABLE academic_sessions(token_hash TEXT PRIMARY KEY,tenant TEXT NOT NULL,subject TEXT NOT NULL,expires_at INTEGER NOT NULL)");
 const db={prepare(q){const stmt=sql.prepare(q);return {all:async()=>({success:true,results:stmt.all()}),bind(...args){return {first:async()=>stmt.get(...args),run:async()=>stmt.run(...args)}}}}};
 return {sql,db};
}
test("read-only schema check refuses absent or nonunique transaction storage",async()=>{
 const {db,sql}=fixture({schema:false});assert.deepEqual(await inspectBrowserStorage(db),{transactions:false,sessions:false});
 sql.exec("CREATE TABLE auth_transactions(state_hash TEXT,browser_hash TEXT,payload TEXT,expires_at INTEGER)");assert.deepEqual(await inspectBrowserStorage(db),{transactions:false,sessions:false});
 assert.deepEqual(await inspectBrowserStorage(fixture().db),{transactions:true,sessions:true});
});
test("browser-bound atomic transaction consumes only one callback",async()=>{
 const {db}=fixture(),browser="a".repeat(43),login=await beginLogin(config,1000);login.transaction.mode=config.mode;login.transaction.tenant="school";
 const u=new URL(login.url);assert.equal(u.origin,STAGING_ISSUER);assert.equal(u.searchParams.get("code_challenge_method"),"S256");
 await saveTransaction(db,login.transaction,browser,1000);
 const callback=config.redirectUri+"?code=fixture&state="+login.transaction.state;
 await assert.rejects(consumeCallback(callback,config,s=>takeTransaction(db,s,"b".repeat(43),1001),1001));
 const results=await Promise.allSettled([1,2].map(()=>consumeCallback(callback,config,s=>takeTransaction(db,s,browser,1001),1001)));
 assert.equal(results.filter(r=>r.status==="fulfilled").length,1);assert.equal(results.find(r=>r.status==="fulfilled").value.tenant,"school");
});
test("PKCE exchange stays at exact endpoint and returns expiry, rejects oversized token response",async()=>{
 const cb={code:"fixture",redirectUri:c.redirectUri,verifier:"v".repeat(43)};
 const value=await exchangeCode(config,cb,async(url,o)=>{assert.equal(url,config.tokenEndpoint);assert.equal(o.redirect,"error");assert.equal(o.body.get("redirect_uri"),c.redirectUri);assert.equal(o.body.get("code_verifier"),cb.verifier);return Response.json({access_token:"a",id_token:"i",token_type:"Bearer",expires_in:3600});});
 assert.equal(value.expiresIn,3600);
 await assert.rejects(exchangeCode(config,cb,async()=>Response.json({access_token:"a".repeat(70000),id_token:"i",token_type:"Bearer"})));
});
test("signed ID token validates nonce and exact client audience",async()=>{
 const keys=await crypto.subtle.generateKey({name:"RSASSA-PKCS1-v1_5",modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:"SHA-256"},true,["sign","verify"]);
 const jwk={...await crypto.subtle.exportKey("jwk",keys.publicKey),kid:"fixture"};
 const enc=v=>Buffer.from(JSON.stringify(v)).toString("base64url");const raw=enc({alg:"RS256",typ:"JWT",kid:"fixture"})+"."+enc({iss:config.issuer,aud:c.clientId,sub:"s",nonce:"expected",iat:1000,exp:1100});
 const signed=raw+"."+Buffer.from(await crypto.subtle.sign("RSASSA-PKCS1-v1_5",keys.privateKey,new TextEncoder().encode(raw))).toString("base64url");
 const fetcher=async(url)=>{assert.equal(url,config.jwksUrl);return Response.json({keys:[jwk]});};
 assert.deepEqual(await verifyIdToken(signed,config,"expected",fetcher,1001),{subject:"s",expiresAt:1100});
 await assert.rejects(verifyIdToken(signed,config,"wrong",fetcher,1001));
 await assert.rejects(verifyIdToken(signed,{...config,audience:"other"},"expected",fetcher,1001));
});
test("session contains only hashed handle, expiry, tenant and subject; expires and revokes",async()=>{
 const {db,sql}=fixture(),principal={tenant:"school",subject:"student"};
 const {token,expiresAt}=await persistSession(db,principal,1100,1000);assert.equal(expiresAt,1100);
 assert.notEqual(sql.prepare("SELECT token_hash FROM academic_sessions").get().token_hash,token);
 assert.deepEqual(await readSession(db,token,1099),principal);assert.equal(await readSession(db,token,1100),null);
 await revokeSession(db,token);assert.equal(await readSession(db,token,1099),null);
 await assert.rejects(persistSession(db,principal,1901,1000));await assert.rejects(persistSession(db,{tenant:"",subject:"s"},1100,1000));
});
