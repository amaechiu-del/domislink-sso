import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import {createHash,generateKeyPairSync} from 'node:crypto';
import {clientGrantAllowed,storeUserTokenPair} from '../oauth-client-policy.mjs';
import {reporterStatus,citySubject} from '../platform-digital-id.mjs';
import worker from '../recovered/index.js';

const issuer='https://sso.domislink.com',redirect='https://fixture.domislink.com/callback',clientId='test-client',code='fixture-code',refresh='b'.repeat(64),access='a'.repeat(43),verifier='v'.repeat(43),future='2099-01-01T00:00:00.000Z';
const hash=value=>createHash('sha256').update(value).digest('base64url');
const {privateKey}=generateKeyPairSync('rsa',{modulusLength:2048});
const key=privateKey.export({type:'pkcs8',format:'pem'});
const fixtureClient={client_id:clientId,enabled:1,allowed_scopes:'openid profile email phone',redirect_uris:JSON.stringify([redirect])};

function setup(t){
 const db=new DatabaseSync(':memory:');t.after(()=>db.close());
 db.exec('PRAGMA foreign_keys=ON');
 for(const name of ['0001_identity_users','0002_oidc_core','0003_identity_methods','0004_rate_limits','0005_service_principals','0006_platform_digital_id'])db.exec(readFileSync(new URL('../migrations/'+name+'.sql',import.meta.url),'utf8'));
 db.prepare('INSERT INTO users(id,email,full_name,email_verified_at) VALUES(?,?,?,?)').run('alice','alice@example.test','Alice','2026-01-01');
 db.prepare('INSERT INTO sso_clients(client_id,client_name,redirect_uris,allowed_scopes,enabled,created_at) VALUES(?,?,?,?,1,?)').run(clientId,'Fixture',fixtureClient.redirect_uris,fixtureClient.allowed_scopes,'2026-01-01');
 db.prepare('INSERT INTO sso_clients(client_id,client_name,redirect_uris,created_at) VALUES(?,?,?,?)').run('other','Other',JSON.stringify([redirect]),'2026-01-01');
 db.prepare('INSERT INTO sso_authorization_codes(code_hash,client_id,user_id,redirect_uri,code_challenge,nonce,scope,expires_at) VALUES(?,?,?,?,?,?,?,?)').run(hash(code),clientId,'alice',redirect,hash(verifier),'nonce-fixture','openid email',future);
 db.prepare('INSERT INTO sso_refresh_tokens(token_hash,client_id,user_id,scope,expires_at) VALUES(?,?,?,?,?)').run(hash(refresh),clientId,'alice','openid email',future);
 db.prepare('INSERT INTO sso_access_tokens(token_hash,client_id,user_id,scope,expires_at) VALUES(?,?,?,?,?)').run(hash(access),clientId,'alice','openid email',future);
 db.prepare('INSERT INTO sso_platform_digital_ids VALUES(?,?,?,?,?,?)').run('alice','fictional-id','active','platform-reporting-v1','2026-01-01','2026-01-01');
 const hooks={beforeFirst:null,beforeBatch:null};
 const DB={
  prepare(sql){
   let params=[];
   return {bind(...args){params=args;return this},
    async first(){hooks.beforeFirst?.(sql);return db.prepare(sql).get(...params)??null},
    async all(){return {results:db.prepare(sql).all(...params)}},
    async run(){const r=db.prepare(sql).run(...params);return {meta:{changes:Number(r.changes)}}}
   }
  },
  async batch(stmts){
   hooks.beforeBatch?.();db.exec('BEGIN');
   try{const result=[];for(const s of stmts)result.push(await s.run());db.exec('COMMIT');return result}
   catch(error){db.exec('ROLLBACK');throw error}
  }
 };
 const env={DB,SSO_ISSUER:issuer,APP_ORIGIN:issuer,OIDC_PRIVATE_KEY_PEM:key,SSO_PLATFORM_DIGITAL_ID_ENABLED:'true',CITY_OIDC_CLIENT_ID:clientId};
 const grant=(fields)=>worker.fetch(new Request(issuer+'/oauth/token',{method:'POST',body:new URLSearchParams(fields)}),env);
 const authorization=(fields={})=>grant({grant_type:'authorization_code',client_id:clientId,code,redirect_uri:redirect,code_verifier:verifier,...fields});
 const rotate=(fields={})=>grant({grant_type:'refresh_token',client_id:clientId,refresh_token:refresh,...fields});
 const userinfo=(token='Bearer '+access)=>worker.fetch(new Request(issuer+'/oauth/userinfo',{headers:{Authorization:token}}),env);
 const report=()=>reporterStatus(env,{subject:'alice',audience:'domislink-city',purpose:'community-square-report'});
 const city=()=>citySubject(env,{token:access,audience:'domislink-city',purpose:'city-access-token'});
 const counts=()=>['sso_access_tokens','sso_refresh_tokens'].map(table=>db.prepare('SELECT count(*) n FROM '+table).get().n);
 const used=()=>db.prepare('SELECT used_at FROM sso_authorization_codes WHERE code_hash=?').get(hash(code)).used_at;
 const revoked=()=>db.prepare('SELECT revoked_at FROM sso_refresh_tokens WHERE token_hash=?').get(hash(refresh)).revoked_at;
 return {db,env,hooks,authorization,rotate,userinfo,report,city,counts,used,revoked};
}
const invalid=async response=>{assert.equal(response.status,400);assert.deepEqual(await response.json(),{error:'invalid_grant'})};
test('shared policy accepts exact current scope and redirect only',()=>{
 assert.equal(clientGrantAllowed(fixtureClient,'openid email',redirect),true);
 for(const scope of ['email','openid email email','openid admin','openid email_extra','',null])assert.equal(clientGrantAllowed(fixtureClient,scope,redirect),false);
 assert.equal(clientGrantAllowed({...fixtureClient,enabled:0},'openid',redirect),false);
 assert.equal(clientGrantAllowed({...fixtureClient,allowed_scopes:'openid'},'openid email',redirect),false);
 for(const u of [redirect+'?next=1',redirect+'/', 'https://other.domislink.com/callback'])assert.equal(clientGrantAllowed(fixtureClient,'openid',u),false);
 assert.equal(clientGrantAllowed({...fixtureClient,redirect_uris:'malformed'},'openid',redirect),false);
});
test('actual HTTP authorization, userinfo and refresh work with active current registration',async t=>{
 const f=setup(t),response=await f.authorization();assert.equal(response.status,200);
 const tokens=await response.json();assert.match(tokens.access_token,/^[A-Za-z0-9_-]{43}$/);assert.equal(tokens.scope,'openid email');
 assert.equal((await f.userinfo('Bearer '+tokens.access_token)).status,200);
 assert.deepEqual(await (await f.userinfo('Bearer '+tokens.access_token)).json(),{sub:'alice',aud:clientId,email:'alice@example.test',email_verified:true});
 await invalid(await f.authorization());
 const next=await f.rotate({refresh_token:tokens.refresh_token});assert.equal(next.status,200);
 await invalid(await f.rotate({refresh_token:tokens.refresh_token}));assert.deepEqual(f.counts(),[3,3]);
});
test('disabled, unregistered redirect and narrowed scope deny code before consumption',async t=>{
 const f=setup(t);
 f.db.exec("UPDATE sso_clients SET enabled=0 WHERE client_id='test-client'");await invalid(await f.authorization());
 f.db.prepare('UPDATE sso_clients SET enabled=1,redirect_uris=? WHERE client_id=?').run(JSON.stringify(['https://fixture.domislink.com/new']),clientId);await invalid(await f.authorization());
 f.db.prepare('UPDATE sso_clients SET allowed_scopes=?,redirect_uris=? WHERE client_id=?').run('openid',fixtureClient.redirect_uris,clientId);await invalid(await f.authorization());
 await invalid(await f.authorization({client_id:'other'}));assert.equal(f.used(),null);assert.deepEqual(f.counts(),[1,1]);
});
test('invalid PKCE, malformed persisted scope and disabled users cannot create or consume code',async t=>{
 const f=setup(t);await invalid(await f.authorization({code_verifier:'x'.repeat(43)}));
 f.db.exec("UPDATE sso_authorization_codes SET scope='email'");await invalid(await f.authorization());
 f.db.exec("UPDATE sso_authorization_codes SET scope='openid email';UPDATE users SET status='disabled' WHERE id='alice'");await invalid(await f.authorization());
 assert.equal(f.used(),null);assert.deepEqual(f.counts(),[1,1]);
});
test('refresh checks active registration and current scope before rotating, preserving rejected token',async t=>{
 const f=setup(t);f.db.exec("UPDATE sso_clients SET enabled=0 WHERE client_id='test-client'");await invalid(await f.rotate());
 f.db.exec("UPDATE sso_clients SET enabled=1,allowed_scopes='openid' WHERE client_id='test-client'");await invalid(await f.rotate());
 f.db.exec("UPDATE sso_clients SET allowed_scopes='openid email' WHERE client_id='test-client'; UPDATE users SET status='disabled' WHERE id='alice'");await invalid(await f.rotate());
 await invalid(await f.rotate({client_id:'other'}));assert.equal(f.revoked(),null);assert.deepEqual(f.counts(),[1,1]);
});
test('userinfo and private City RPC reject retired registration and stale scope immediately',async t=>{
 const f=setup(t);assert.equal((await f.userinfo()).status,200);assert.equal((await f.city()).subject,'alice');assert.equal((await f.report()).registered,true);
 assert.equal((await f.userinfo(access)).status,401);assert.equal((await f.userinfo('Bearer invalid')).status,401);
 f.db.exec("UPDATE sso_clients SET enabled=0 WHERE client_id='test-client'");assert.equal((await f.userinfo()).status,401);await assert.rejects(f.city);await assert.rejects(f.report);
 f.db.exec("UPDATE sso_clients SET enabled=1,allowed_scopes='openid' WHERE client_id='test-client'");assert.equal((await f.userinfo()).status,401);await assert.rejects(f.city);
 f.db.exec("UPDATE sso_clients SET allowed_scopes='email' WHERE client_id='test-client'");await assert.rejects(f.report);
});
test('conditional code consumption blocks a registration race without inserting tokens',async t=>{
 const f=setup(t);f.hooks.beforeFirst=sql=>{
  if(sql.startsWith('UPDATE sso_authorization_codes'))f.db.exec("UPDATE sso_clients SET enabled=0 WHERE client_id='test-client'");
 };
 await invalid(await f.authorization());assert.equal(f.used(),null);assert.deepEqual(f.counts(),[1,1]);
});
test('atomic token-pair insert fails closed if registration changes after grant consumption',async t=>{
 const f=setup(t);f.hooks.beforeBatch=()=>f.db.exec("UPDATE sso_clients SET allowed_scopes='openid' WHERE client_id='test-client'");
 await invalid(await f.authorization());assert.notEqual(f.used(),null);assert.deepEqual(f.counts(),[1,1]);
});
test('conditional refresh rotation blocks a registration race before token revocation',async t=>{
 const f=setup(t);f.hooks.beforeFirst=sql=>{
  if(sql.startsWith('UPDATE sso_refresh_tokens'))f.db.exec("UPDATE sso_clients SET enabled=0 WHERE client_id='test-client'");
 };
 await invalid(await f.rotate());assert.equal(f.revoked(),null);assert.deepEqual(f.counts(),[1,1]);
});
test('shared token-pair storage denies a changed or disabled client without writes',async t=>{
 const f=setup(t);f.db.exec("UPDATE sso_clients SET enabled=0 WHERE client_id='test-client'");
 assert.equal(await storeUserTokenPair(f.env,fixtureClient,'alice','openid email','a-hash',future,'r-hash',future),false);
 assert.deepEqual(f.counts(),[1,1]);
});
