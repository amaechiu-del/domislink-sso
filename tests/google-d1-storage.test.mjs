import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFileSync,readdirSync } from 'node:fs';
import {reviewGoogleStorage} from '../review/google-d1-storage.mjs';
import {beginGoogle} from '../review/google-oidc.mjs';
const migrations=readdirSync(new URL('../migrations/',import.meta.url)).filter(n=>n.endsWith('.sql')).sort().map(n=>readFileSync(new URL('../migrations/'+n,import.meta.url),'utf8'));
const proposal=readFileSync(new URL('../review/google-d1-schema.review.sql',import.meta.url),'utf8');
function fixture(t){
 const db=new DatabaseSync(':memory:');t.after(()=>db.close());db.exec('PRAGMA foreign_keys=ON');for(const sql of migrations)db.exec(sql);db.exec(proposal);
 let time=Date.now();
 const DB={prepare(sql){let args=[];return {bind(...a){args=a;return this},async first(){return db.prepare(sql).get(...args)??null},async run(){return {success:true,meta:{changes:Number(db.prepare(sql).run(...args).changes)}}}}}};
 const storage=reviewGoogleStorage(DB,{enabled:true,clock:()=>time});return {db,DB,storage,now:()=>time,advance:n=>{time+=n}};
}
const digest=async value=>Buffer.from(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(value))).toString('base64url');
const config={enabled:true,ssoOrigin:'https://sso-staging.domislink.com',clientId:'fixture-review-client.apps.googleusercontent.com',clientSecret:'fixture-not-a-secret',redirectUri:'https://sso-staging.domislink.com/auth/google/callback'};
test('real migrated SQLite browser-bound transaction permits one concurrent consume only',async t=>{
 const f=fixture(t),tx=f.storage.tx;
 const start=await beginGoogle(config,tx,'/oauth/authorize?client_id=fixture',f.now()),params=new URL(start.authorizationUrl).searchParams;
 const state=await digest(params.get('state')),browser=await digest(start.browser);
 const row=f.db.prepare('SELECT * FROM sso_google_oidc_transactions').get();assert.equal(row.state_hash,state);assert.equal(row.browser_hash,browser);
 assert.notEqual(row.state_hash,params.get('state'));assert.notEqual(row.browser_hash,start.browser);
 assert.equal(await tx.consume(state,'x'.repeat(43),f.now()),null);
 const attempts=await Promise.all(Array.from({length:12},()=>tx.consume(state,browser,f.now())));
 assert.equal(attempts.filter(Boolean).length,1);const claimed=attempts.find(Boolean);
 assert.equal(claimed.nonce,params.get('nonce'));assert.equal(await digest(claimed.verifier),params.get('code_challenge'));
 assert.equal(await tx.consume(state,browser,f.now()),null);assert.equal(f.db.prepare('SELECT count(*) n FROM sso_google_oidc_transactions').get().n,0);
});
test('default-off, expired, duplicate, bounded storage, malformed values and unsafe return paths fail closed',async t=>{
 const f=fixture(t),tx=f.storage.tx;assert.throws(()=>reviewGoogleStorage(f.DB));
 const row={stateHash:'a'.repeat(43),browserHash:'b'.repeat(43),nonce:'c'.repeat(43),verifier:'d'.repeat(43),clientId:config.clientId,redirectUri:config.redirectUri,expiresAt:f.now()+1000,returnPath:'/account'};
 assert.equal(await tx.create(row),true);assert.equal(await tx.create(row),false);
 await assert.rejects(tx.create({...row,stateHash:'invalid'}));await assert.rejects(tx.create({...row,returnPath:'https://external.invalid'}));await assert.rejects(tx.create({...row,expiresAt:f.now()+300001}));
 f.advance(1001);assert.equal(await tx.consume(row.stateHash,row.browserHash,f.now()-1001),null);assert.equal(await tx.create({...row,expiresAt:f.now()+1000}),true);
 const insert=f.db.prepare('INSERT INTO sso_google_oidc_transactions VALUES(?,?,?,?,?,?,?,?)');
 for(let i=0;i<999;i++)insert.run(String(i).padStart(43,'z'),row.browserHash,row.nonce,row.verifier,row.clientId,row.redirectUri,f.now()+1000,'/account');
 assert.equal(await tx.create({...row,stateHash:'e'.repeat(43),expiresAt:f.now()+1000}),false);
 assert.equal(f.db.prepare('SELECT count(*) n FROM sso_google_oidc_transactions').get().n,1000);
});
test('mapping reads immutable provider identity only; existing email does not establish a mapping',async t=>{
 const {db,storage}=fixture(t);const repo=storage.repository;
 db.prepare('INSERT INTO users(id,email,full_name) VALUES(?,?,?)').run('local-a','Existing@example.invalid','Fixture');
 db.prepare('INSERT INTO users(id,email,full_name) VALUES(?,?,?)').run('local-b','other@example.invalid','Other fixture');
 assert.equal(await repo.emailExists('existing@example.invalid'),true);
 assert.equal(await repo.lookup('https://accounts.google.com','external-one'),null);
 db.prepare('INSERT INTO sso_google_subjects VALUES(?,?,?,?)').run('https://accounts.google.com','external-one','local-a','active');
 assert.equal((await repo.lookup('https://accounts.google.com','external-one')).userId,'local-a');
 assert.throws(()=>db.prepare("UPDATE sso_google_subjects SET user_id='local-b'").run());
 assert.throws(()=>db.prepare('INSERT INTO sso_google_subjects VALUES(?,?,?,?)').run('https://accounts.google.com','external-one','local-b','active'));
 db.prepare("UPDATE users SET status='disabled' WHERE id='local-a'").run();assert.equal((await repo.lookup('https://accounts.google.com','external-one')).userStatus,'disabled');
 assert.equal(await repo.lookup('https://accounts.google.com','unknown'),null);await assert.rejects(repo.lookup('https://foreign.invalid','external-one'));
 assert.equal(typeof repo.link,'undefined');assert.equal(typeof repo.provision,'undefined');assert.deepEqual(db.prepare('PRAGMA foreign_key_check').all(),[]);
});
