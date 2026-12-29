import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import {rotationRepository} from '../lib/d1-service-rotation.mjs';
import {rotateServiceCredential} from '../lib/service-credential-rotation.mjs';
test('rotation retires old credential atomically and rejects replay',async()=>{
 const sql=new DatabaseSync(':memory:');
 try{
 sql.exec('PRAGMA foreign_keys=ON');
 for(const name of ['service-identities','service-rotation'])sql.exec(readFileSync(new URL('../proposals/'+name+'.sql',import.meta.url),'utf8'));
 sql.prepare('INSERT INTO sso_service_clients(client_id,subject,app_id,enabled,created_at) VALUES(?,?,?,?,?)').run('social','service-social','social',1,100);
 sql.prepare('INSERT INTO sso_service_credentials(client_id,credential_id,secret_digest,created_at,expires_at) VALUES(?,?,?,?,?)').run('social','old','digest',100,10000);
 const db={prepare:q=>({bind:(...args)=>({run:async()=>({success:true,meta:{changes:Number(sql.prepare(q).run(...args).changes)}})})})};
 const repository=rotationRepository(db),now=200;
 const args={repository,principal:{authenticated:true,canManageServiceCredentials:true,clientId:'social'},clientId:'social',oldCredentialId:'old',pepper:'ab'.repeat(32),now};
 assert.equal(await rotateServiceCredential({...args,principal:{...args.principal,clientId:'other'}}),null);
 await assert.rejects(()=>repository.rotateActiveCredential({clientId:'social',oldCredentialId:'old',now,replacement:{clientId:'social',credentialId:'old',secretDigest:'digest',createdAt:now,expiresAt:10000,revokedAt:null}}));
 assert.equal(sql.prepare("SELECT revoked_at FROM sso_service_credentials WHERE credential_id='old'").get().revoked_at,null);
 const issued=await rotateServiceCredential(args);
 assert.ok(issued.secret);
 assert.equal(sql.prepare("SELECT revoked_at FROM sso_service_credentials WHERE credential_id='old'").get().revoked_at,now);
 assert.equal(sql.prepare('SELECT COUNT(*) AS n FROM sso_service_credentials WHERE revoked_at IS NULL').get().n,1);
 await assert.rejects(()=>rotateServiceCredential(args));
 }finally{sql.close();}
});
