import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import {recordServiceAudit} from '../lib/service-audit.mjs';
import {listCredentialExpirations} from '../lib/service-expiration.mjs';
test('audit and expiration records exclude credential secrets',async()=>{
 const sql=new DatabaseSync(':memory:');
 try{
 sql.exec('PRAGMA foreign_keys=ON');
 for(const name of ['service-identities','service-audit'])sql.exec(readFileSync(new URL('../proposals/'+name+'.sql',import.meta.url),'utf8'));
 sql.exec("INSERT INTO sso_service_clients VALUES('social','service-social','social',1,100); INSERT INTO sso_service_credentials VALUES('social','old','protected-digest',100,200,NULL)");
 const db={prepare:q=>({bind:(...args)=>({run:async()=>({success:true,meta:{changes:Number(sql.prepare(q).run(...args).changes)}}),all:async()=>({success:true,results:sql.prepare(q).all(...args)})})})};
 assert.equal(await recordServiceAudit({db,clientId:'social',eventType:'token_issued',now:150,secret:'never-store'}),true);
 assert.equal(await recordServiceAudit({db,clientId:'social',eventType:'invalid',now:150}),false);
 assert.equal(sql.prepare('SELECT COUNT(*) AS n FROM sso_service_audit').get().n,1);
 const principal={authenticated:true,canManageServiceCredentials:true,clientId:'social'};
 const result=await listCredentialExpirations({db,principal,clientId:'social',now:200});
 assert.deepEqual(result.credentials,[{credentialId:'old',expiresAt:200,status:'expired'}]);
 assert.equal(await listCredentialExpirations({db,principal,clientId:'other',now:200}),null);
 }finally{sql.close();}
});
