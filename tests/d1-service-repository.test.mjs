import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import {serviceRepository} from '../lib/d1-service-repository.mjs';
import {generateServiceCredential} from '../lib/service-credentials.mjs';
import {requestServiceToken} from '../lib/service-token-request.mjs';
test('persistent authorization isolates clients and rejects revoked credentials',async()=>{
 const sql=new DatabaseSync(':memory:');
 try{
 sql.exec('PRAGMA foreign_keys=ON');
 sql.exec(readFileSync(new URL('../proposals/service-identities.sql',import.meta.url),'utf8'));
 const db={prepare:q=>({bind:(...args)=>()=>({success:true,results:sql.prepare(q).all(...args)})}),batch:async statements=>statements.map(s=>s())};
 const now=1000000,pepper='ab'.repeat(32);
 sql.prepare('INSERT INTO sso_service_clients(client_id,subject,app_id,enabled,created_at) VALUES(?,?,?,?,?)').run('social','service-social','social',1,now);
 sql.prepare('INSERT INTO sso_service_permissions(client_id,audience,scope) VALUES(?,?,?)').run('social','communications','email:preflight');
 const {secret,record}=await generateServiceCredential({clientId:'social',pepper,now});
 sql.prepare('INSERT INTO sso_service_credentials(client_id,credential_id,secret_digest,created_at,expires_at) VALUES(?,?,?,?,?)').run(record.clientId,record.credentialId,record.secretDigest,record.createdAt,record.expiresAt);
 const repository=serviceRepository(db);
 const args={repository,clientId:'social',credentialId:record.credentialId,secret,pepper,now,audience:'communications',scopes:['email:preflight'],signAccessToken:async()=> 'test-token'};
 assert.equal((await requestServiceToken(args)).access_token,'test-token');
 assert.equal(await requestServiceToken({...args,clientId:'other'}),null);
 assert.equal(await requestServiceToken({...args,audience:'pay'}),null);
 sql.prepare('UPDATE sso_service_credentials SET revoked_at=? WHERE client_id=? AND credential_id=?').run(now,'social',record.credentialId);
 assert.equal(await requestServiceToken(args),null);
 }finally{sql.close();}
});
