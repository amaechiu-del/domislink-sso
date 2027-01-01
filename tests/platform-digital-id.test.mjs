import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {reporterStatus,citySubject,platformDigitalId} from '../platform-digital-id.mjs';
const hash=s=>createHash('sha256').update(s).digest('base64url');
const issuer='https://sso.domislink.com',token='a'.repeat(43);
function setup(){
 const db=new DatabaseSync(':memory:');
 db.exec('PRAGMA foreign_keys=ON;');
 for(const file of ['0001_identity_users','0002_oidc_core','0003_identity_methods','0006_platform_digital_id'])db.exec(readFileSync(new URL('../migrations/'+file+'.sql',import.meta.url),'utf8'));
 const insert=db.prepare('INSERT INTO users(id,email,full_name,email_verified_at) VALUES(?,?,?,?)');
 insert.run('alice','a@example.test','Alice','2026-01-01');insert.run('bob','b@example.test','Bob',null);
 db.exec("INSERT INTO sso_clients(client_id,client_name,redirect_uris,created_at) VALUES('city','City','[]','2026-01-01'),('other','Other','[]','2026-01-01'); INSERT INTO sso_sessions VALUES('sa','alice-session','alice','2026-01-01','2099-01-01'),('sb','bob-session','bob','2026-01-01','2099-01-01')");
 db.prepare('INSERT INTO sso_access_tokens(token_hash,client_id,user_id,scope,expires_at) VALUES(?,?,?,?,?)').run(hash(token),'city','alice','openid','2099-01-01');
 const DB={prepare(sql){let params=[];const s=db.prepare(sql);return {bind(...v){params=v;return this},async first(){return s.get(...params)??null},async run(){const r=s.run(...params);return {success:true,meta:{changes:Number(r.changes)}}}}}};
 const env={DB,SSO_ISSUER:issuer,SSO_PLATFORM_DIGITAL_ID_ENABLED:'true',CITY_OIDC_CLIENT_ID:'city'};
 const status=subject=>reporterStatus(env,{subject,audience:'domislink-city',purpose:'community-square-report'});
 const req=(path,session='alice-session',origin=issuer,method='POST',body='consent=yes')=>platformDigitalId(new Request(issuer+path,{method,headers:{Origin:origin,'Content-Type':'application/x-www-form-urlencoded'},...(method==='POST'?{body}:{})}),env,{sessionHash:async()=>session});
 const auth=t=>citySubject(env,{token:t,audience:'domislink-city',purpose:'city-access-token'});
 return {db,env,status,req,auth};
}
test('existing account is not an enrolled platform ID; affirmative same-origin enrollment is idempotent',async()=>{const {db,status,req}=setup();assert.equal((await status('alice')).status,'unregistered');assert.equal((await req('/digital-id/register')).status,303);assert.equal((await status('alice')).registered,true);await req('/digital-id/register');assert.equal(db.prepare('SELECT count(*) n FROM sso_platform_digital_ids').get().n,1);assert.match(await (await req('/digital-id','alice-session',issuer,'GET')).text(),/active/);assert.equal((await status('bob')).registered,false)});
test('blocks spoofing, cross-origin, missing consent, unverified contact and expired session',async()=>{const {db,status,req}=setup();assert.equal((await req('/digital-id/register','alice-session','https://evil.test')).status,403);assert.equal((await req('/digital-id/register','alice-session',issuer,'POST','consent=no')).status,400);assert.equal((await req('/digital-id/register','bob-session')).status,403);assert.equal((await req('/digital-id/register','missing')).status,401);db.exec("UPDATE sso_sessions SET expires_at='2000-01-01' WHERE user_id='alice'");assert.equal((await req('/digital-id/register')).status,401);assert.equal((await status('alice')).registered,false)});
test('revocation cannot be overwritten by re-enrollment; disabled account and removed contact suspend',async()=>{const {db,status,req}=setup();await req('/digital-id/register');db.exec("UPDATE users SET status='disabled' WHERE id='alice'");assert.equal((await status('alice')).status,'suspended');db.exec("UPDATE users SET status='active',email_verified_at=NULL WHERE id='alice'");assert.equal((await status('alice')).status,'suspended');db.exec("UPDATE users SET email_verified_at='2026-01-01' WHERE id='alice'");await req('/digital-id/revoke');await req('/digital-id/register');assert.equal((await status('alice')).status,'revoked')});
test('opaque SSO token resolves immutable subject only for exact enabled City client and active user',async()=>{const {db,auth}=setup();assert.equal((await auth(token)).subject,'alice');await assert.rejects(auth('x'.repeat(43)));await assert.rejects(auth('a.b.c'));db.exec("UPDATE sso_clients SET enabled=0 WHERE client_id='city'");await assert.rejects(auth(token));db.exec("UPDATE sso_clients SET enabled=1 WHERE client_id='city'; UPDATE sso_access_tokens SET client_id='other'");await assert.rejects(auth(token));db.exec("UPDATE sso_access_tokens SET client_id='city',revoked_at='2026-01-01'");await assert.rejects(auth(token))});
test('disabled flag, wrong purpose or audience, and unauthenticated browser never return registration',async()=>{const {env,status,req}=setup();await assert.rejects(reporterStatus(env,{subject:'alice',audience:'other',purpose:'community-square-report'}));env.SSO_PLATFORM_DIGITAL_ID_ENABLED='false';await assert.rejects(status('alice'));assert.equal((await req('/digital-id/register')).status,404)});
test('actual SSO HTTP entry exposes enrollment only for a validated session, not an arbitrary subject',async()=>{
 const {db,env,status}=setup();const {default:worker}=await import('../recovered/index.js');
 db.prepare("UPDATE sso_sessions SET token_hash=? WHERE user_id='alice'").run(hash('actual-fixture-cookie'));
 const request=(path,method='GET',cookie='actual-fixture-cookie',body='')=>new Request(issuer+path,{method,headers:{Cookie:'dl_sso_session='+cookie,Origin:issuer,'Content-Type':'application/x-www-form-urlencoded'},...(method==='POST'?{body}:{})});
 const guest=await worker.fetch(request('/digital-id','GET','wrong-cookie'),env);assert.equal(guest.status,302);
 const page=await worker.fetch(request('/digital-id'),env);assert.equal(page.status,200);assert.match(await page.text(),/Register my Digital ID/);
 const forged=await worker.fetch(request('/digital-id/register','POST','actual-fixture-cookie','consent=yes&subject=bob'),env);assert.equal(forged.status,400);assert.equal((await status('alice')).registered,false);const reg=await worker.fetch(request('/digital-id/register','POST','actual-fixture-cookie','consent=yes'),env);assert.equal(reg.status,303);assert.equal((await status('alice')).registered,true);assert.equal((await status('bob')).registered,false);
});

test('active account can revoke effective suspension after losing verified contact; revoked remains final',async()=>{
 const {db,status,req}=setup();await req('/digital-id/register');
 const before=db.prepare('SELECT id,registered_at,consent_version FROM sso_platform_digital_ids WHERE user_id=?').get('alice');
 db.exec("UPDATE users SET email_verified_at=NULL WHERE id='alice'");
 assert.equal((await status('alice')).status,'suspended');
 const page=await req('/digital-id','alice-session',issuer,'GET');const html=await page.text();
 assert.match(html,/Suspended/);assert.match(html,/still revoke this ID even without verified contact/);assert.match(html,/Revoke my platform ID/);assert.match(html,/does not delete your account, remove existing reports or sign you out/);assert.doesNotMatch(html,/Register my Digital ID|a@example.test|alice-session/);assert.equal(page.headers.get('cache-control'),'no-store');assert.equal(page.headers.get('referrer-policy'),'same-origin');
 assert.equal((await req('/digital-id/revoke')).status,303);assert.equal((await status('alice')).status,'revoked');
 db.exec("UPDATE users SET email_verified_at='2026-01-01' WHERE id='alice'");
 assert.equal((await req('/digital-id/register')).status,409);assert.equal((await status('alice')).status,'revoked');
 assert.deepEqual(db.prepare('SELECT id,registered_at,consent_version FROM sso_platform_digital_ids WHERE user_id=?').get('alice'),before);
 assert.equal((await req('/digital-id/revoke')).status,303);assert.equal((await req('/digital-id/revoke','bob-session')).status,409);assert.equal((await status('bob')).status,'unregistered');
});
test('explicit suspension remains suspended until own-account revocation; other user cannot revoke it',async()=>{
 const {db,status,req}=setup();await req('/digital-id/register');db.exec("UPDATE sso_platform_digital_ids SET status='suspended' WHERE user_id='alice'");
 assert.match(await(await req('/digital-id','alice-session',issuer,'GET')).text(),/still revoke this ID/);
 assert.equal((await req('/digital-id/register')).status,409);assert.equal((await req('/digital-id/revoke','bob-session')).status,409);assert.equal((await status('alice')).status,'suspended');
 assert.equal((await req('/digital-id/revoke')).status,303);assert.equal((await status('alice')).status,'revoked');
 const revoked=await(await req('/digital-id','alice-session',issuer,'GET')).text();assert.match(revoked,/Revoked/);assert.doesNotMatch(revoked,/name="consent"/);
});
test('forms require exactly one affirmative consent, strict MIME, same-site metadata and bounded bytes',async()=>{
 const {db,env,req,status}=setup();for(const body of ['consent=yes&consent=no','consent=no&consent=yes','consent=yes&user_id=bob','consent=yes&extra=x'])assert.equal((await req('/digital-id/register','alice-session',issuer,'POST',body)).status,400);
 assert.equal((await req('/digital-id/register','alice-session',issuer,'POST','consent=yes&'+ 'x'.repeat(1100))).status,413);
 const send=(headers,body='consent=yes')=>platformDigitalId(new Request(issuer+'/digital-id/register',{method:'POST',headers:{Origin:issuer,...headers},body}),env,{sessionHash:async()=> 'alice-session'});
 assert.equal((await send({'Content-Type':'application/x-www-form-urlencoded-evil'})).status,403);assert.equal((await send({'Content-Type':'application/x-www-form-urlencoded','Sec-Fetch-Site':'cross-site'})).status,403);
 assert.equal((await send({'Content-Type':'application/x-www-form-urlencoded'},new Uint8Array([0xff]))).status,400);
 assert.equal(db.prepare('SELECT count(*) n FROM sso_platform_digital_ids').get().n,0);assert.equal((await status('alice')).registered,false);
});
test('unconfirmed D1 writes and changed membership/contact/session are not optimistic 303 successes',async()=>{
 const {db,env,req,status}=setup();const original=env.DB;let simulate='failed';env.DB={prepare(query){const statement=original.prepare(query);if(!query.startsWith('INSERT INTO sso_platform_digital_ids'))return statement;return {bind(...args){statement.bind(...args);return this;},async run(){if(simulate==='failed')return {success:false,meta:{changes:0}};if(simulate==='lost-contact')db.exec("UPDATE users SET email_verified_at=NULL WHERE id='alice'");if(simulate==='session-ended')db.exec("UPDATE sso_sessions SET expires_at='2000-01-01' WHERE user_id='alice'");return statement.run();}};}};
 let response=await req('/digital-id/register');assert.equal(response.status,503);assert.match(await response.text(),/Check your status before trying again/);assert.equal((await status('alice')).registered,false);
 simulate='lost-contact';response=await req('/digital-id/register');assert.equal(response.status,409);assert.equal((await status('alice')).registered,false);
 db.exec("UPDATE users SET email_verified_at='2026-01-01' WHERE id='alice'");simulate='session-ended';response=await req('/digital-id/register');assert.equal(response.status,401);assert.equal((await status('alice')).registered,false);
 env.DB={prepare(){throw Error('secret internal failure')}};response=await req('/digital-id','alice-session',issuer,'GET');assert.equal(response.status,503);assert.doesNotMatch(await response.text(),/secret internal failure/);
});
