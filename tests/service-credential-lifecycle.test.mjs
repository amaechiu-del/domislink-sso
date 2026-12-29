import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import {registerCredential,revokeCredential} from '../lib/service-credential-lifecycle.mjs';
test('credential lifecycle persists only digests and enforces client ownership',async()=>{
 const sql=new DatabaseSync(':memory:');
 try{
 sql.exec('PRAGMA foreign_keys=ON');
 sql.exec(readFileSync(new URL('../proposals/service-identities.sql',import.meta.url),'utf8'));
 const db={prepare:q=>({bind:(...args)=>({run:async()=>({success:true,meta:{changes:Number(sql.prepare(q).run(...args).changes)}})})})};
 const now=1000000,pepper='ab'.repeat(32),clientId='social',principal={authenticated:true,canManageServiceCredentials:true,clientId};
 sql.prepare('INSERT INTO sso_service_clients(client_id,subject,app_id,enabled,created_at) VALUES(?,?,?,?,?)').run(clientId,'service-social',clientId,1,now);
 const args={db,principal,clientId,pepper,now};
 assert.equal(await registerCredential({...args,principal:{...principal,clientId:'other'}}),null);
 const issued=await registerCredential(args);
 const stored=sql.prepare('SELECT * FROM sso_service_credentials').get();
 assert.notEqual(stored.secret_digest,issued.secret);
 assert.equal(await revokeCredential({...args,credentialId:issued.credentialId,principal:{...principal,authenticated:false}}),false);
 assert.equal(await revokeCredential({...args,credentialId:issued.credentialId}),true);
 assert.equal(await revokeCredential({...args,credentialId:issued.credentialId,now:now+1}),true);
 assert.equal(sql.prepare('SELECT revoked_at FROM sso_service_credentials').get().revoked_at,now);
 sql.exec('UPDATE sso_service_clients SET enabled=0');
 assert.equal(await registerCredential(args),null);
 }finally{sql.close();}
});
