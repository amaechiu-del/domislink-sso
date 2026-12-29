import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import {serviceTokenEndpoint} from '../lib/service-token-endpoint.mjs';
import {serviceRepository} from '../lib/d1-service-repository.mjs';
import {generateServiceCredential} from '../lib/service-credentials.mjs';
test('endpoint issues scoped tokens only after persistent authorization and audit',async()=>{
 const sql=new DatabaseSync(':memory:');
 try{
 sql.exec('PRAGMA foreign_keys=ON');
 for(const name of ['service-identities','service-audit','service-rate-limit'])sql.exec(readFileSync(new URL('../proposals/'+name+'.sql',import.meta.url),'utf8'));
 const db={prepare:q=>({bind:(...args)=>({first:async()=>sql.prepare(q).get(...args),run:async()=>({success:true,meta:{changes:Number(sql.prepare(q).run(...args).changes)}}),all:async()=>({success:true,results:sql.prepare(q).all(...args)})})}),batch:async statements=>Promise.all(statements.map(s=>s.all()))};
 const now=1000000,pepper='ab'.repeat(32);
 sql.exec("INSERT INTO sso_service_clients VALUES('social','service-social','social',1,100); INSERT INTO sso_service_permissions VALUES('social','communications','email:preflight')");
 const {secret,record}=await generateServiceCredential({clientId:'social',pepper,now});
 sql.prepare('INSERT INTO sso_service_credentials VALUES(?,?,?,?,?,NULL)').run('social',record.credentialId,record.secretDigest,now,record.expiresAt);
 const fields={grant_type:'client_credentials',client_id:'social',credential_id:record.credentialId,client_secret:secret,audience:'communications',scope:'email:preflight'};
 const req=(patch={})=>new Request('https://sso.domislink.com/oauth/service-token',{method:'POST',body:new URLSearchParams({...fields,...patch})});
 const opts={enabled:true,db,repository:serviceRepository(db),pepper,ratePepper:'cd'.repeat(32),trustedNetwork:'test-network',now,signAccessToken:async()=> 'synthetic-token'};
 assert.equal((await serviceTokenEndpoint(req(),{...opts,enabled:false})).status,503);
 const response=await serviceTokenEndpoint(req(),opts);
 assert.equal(response.status,200);assert.equal(response.headers.get('cache-control'),'no-store');
 assert.equal((await response.json()).access_token,'synthetic-token');
 assert.equal((await serviceTokenEndpoint(req({audience:'pay'}),opts)).status,401);
 assert.equal((await serviceTokenEndpoint(req({client_secret:'00'.repeat(32)}),opts)).status,401);
 assert.equal(sql.prepare("SELECT COUNT(*) AS n FROM sso_service_audit WHERE event_type='token_issued'").get().n,1);
 assert.equal(sql.prepare("SELECT COUNT(*) AS n FROM sso_service_audit WHERE event_type='token_denied'").get().n,2);
 for(let i=0;i<7;i++)assert.equal((await serviceTokenEndpoint(req(),opts)).status,200);
 assert.equal((await serviceTokenEndpoint(req(),opts)).status,429);
 }finally{sql.close();}
});
