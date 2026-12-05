import test from 'node:test';
import assert from 'node:assert/strict';
import { getPlatformProxy } from 'wrangler';
import { fileURLToPath } from 'node:url';
import {readFileSync} from 'node:fs';
import {rotateRefresh} from '../recovered/refresh-rotation.mjs';
import {revokeSubjectClientTokens} from '../recovered/registry-admin.mjs';
import { sha256, randomToken } from '../security.ts';
import worker from '../recovered/index.js';
test('local D1: HTTP registration, audit rollback and rotation/revocation ordering',async()=>{
 const mf=await getPlatformProxy({configPath:fileURLToPath(new URL('../wrangler.local.jsonc',import.meta.url)),persist:false,remoteBindings:false,envFiles:[]});
 try {
 const db=mf.env.DB;
 for(const p of ['0001_identity_users.sql','0002_oidc_core.sql','0005_registry_registration_audit.sql','0006_confidential_clients.sql','0011_token_families.sql']){
 const sql=readFileSync(new URL('../migrations/'+p,import.meta.url),'utf8').replace(/^--.*$/gm,'');
 for(const stmt of sql.split(';').map(s=>s.trim()).filter(Boolean))await db.prepare(stmt).run();
 }
 await db.prepare("INSERT INTO users(id,email,full_name) VALUES('alice','alice@example.test','Alice')").run();
 const token=randomToken(32),hash=await sha256(token);
 await db.prepare("INSERT INTO sso_sessions VALUES('session',?,'alice','2026-01-01T00:00:00.000Z','2099-01-01T00:00:00.000Z')").bind(hash).run();
 const origin='https://domislink-sso-registry-staging.example.workers.dev';
 const env={DB:db,DEPLOYMENT_ENV:'staging',APP_ORIGIN:origin,SSO_ISSUER:origin,REGISTRY_OIDC_CLIENT_ID:'dl_registry',REGISTRY_OIDC_REDIRECT_URI:'https://domislink-onelink-staging.example.workers.dev/api/auth/callback',REGISTRY_ACCESS_GRANTS:'{"alice":"admin"}'};
 const call=()=>worker.fetch(new Request(origin+'/admin/registry/register',{method:'POST',headers:{Origin:origin,'X-DomisLink-Intent':'registry',Cookie:'dl_sso_session='+token}}),env);
 await db.prepare('DROP TABLE sso_registry_registration_audit').run();
 assert.equal((await call()).status,403);
 assert.equal((await db.prepare('SELECT count(*) n FROM sso_clients').first()).n,0);
 await db.prepare(readFileSync(new URL('../migrations/0005_registry_registration_audit.sql',import.meta.url),'utf8').trim()).run();
 assert.equal((await call()).status,200);assert.equal((await call()).status,200);
 assert.equal((await db.prepare('SELECT count(*) n FROM sso_registry_registration_audit').first()).n,1);
 const seed=async h=>db.prepare("INSERT INTO sso_refresh_tokens(token_hash,client_id,user_id,scope,expires_at) VALUES(?,'dl_registry','alice','openid','2099')").bind(h).run();
 const rotate=(oldHash,nextHash)=>rotateRefresh(db,{oldHash,nextHash,accessHash:'access-'+nextHash,clientId:'dl_registry',userId:'alice',scope:'openid',now:'2026-11-29T00:00:00Z',accessExpiry:'2099',refreshExpiry:'2099'});
 await seed('old');
 const outcomes=await Promise.all([rotate('old','next-a'),rotate('old','next-b')]);
 assert.equal(outcomes.filter(Boolean).length,1);
 await revokeSubjectClientTokens(env,{id:'alice'},'dl_registry');
 assert.equal((await db.prepare('SELECT count(*) n FROM sso_refresh_tokens WHERE revoked_at IS NULL').first()).n,0);
 await seed('old2');
 await revokeSubjectClientTokens(env,{id:'alice'},'dl_registry');
 assert.equal(await rotate('old2','next-c'),false);
 }finally{await mf.dispose();}
});
