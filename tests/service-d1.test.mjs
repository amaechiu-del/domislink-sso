import test from 'node:test';
import assert from 'node:assert/strict';
import {getPlatformProxy} from 'wrangler';
import {readFileSync} from 'node:fs';
test('local D1 service principal grants, rotation and revocation',async()=>{
 const proxy=await getPlatformProxy({configPath:'wrangler.local.jsonc',persist:false,remoteBindings:false,envFiles:[]});
 try{
 const db=proxy.env.DB;
 for(const name of ['0001_identity_users','0002_oidc_core','0003_identity_methods','0004_rate_limits','0005_service_principals']){
 const sql=readFileSync(new URL('../migrations/'+name+'.sql',import.meta.url),'utf8');
 for(const statement of sql.replace(/^--.*$/gm,'').split(';').map(s=>s.trim()).filter(Boolean))await db.prepare(statement).run();
 }
 await db.prepare("INSERT INTO sso_clients(client_id,client_name,redirect_uris,created_at) VALUES('fixture','Fixture','[]','2026-01-01')").run();
 const old='a'.repeat(64),next='b'.repeat(64);
 await db.prepare("INSERT INTO sso_service_principals(client_id,subject,secret_hash) VALUES('fixture','service:fixture',?)").bind(old).run();
 assert.equal((await db.prepare("SELECT enabled FROM sso_service_principals WHERE client_id='fixture'").first()).enabled,0);
 await db.prepare("INSERT INTO sso_service_grants VALUES('fixture','pay','pay:lifecycle')").run();
 await db.prepare("UPDATE sso_service_principals SET enabled=1 WHERE client_id='fixture'").run();
 const rotate=await db.prepare("UPDATE sso_service_principals SET secret_hash=? WHERE client_id='fixture' AND secret_hash=?").bind(next,old).run();
 assert.equal(rotate.meta.changes,1);
 assert.equal((await db.prepare("UPDATE sso_service_principals SET secret_hash=? WHERE client_id='fixture' AND secret_hash=?").bind(old,old).run()).meta.changes,0);
 await db.prepare("UPDATE sso_service_principals SET enabled=0 WHERE client_id='fixture'").run();
 assert.equal(await db.prepare("SELECT subject FROM sso_service_principals WHERE client_id='fixture' AND enabled=1").first(),null);
 }finally{await proxy.dispose();}
});
