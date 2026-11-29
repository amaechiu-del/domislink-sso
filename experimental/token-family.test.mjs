import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {revokeFamily,claimFamilyRotation} from './token-family.mjs';
test('family rotation and revocation are scoped and monotonic',async()=>{
 const sql=new DatabaseSync(':memory:');
 try{
 sql.exec("CREATE TABLE experimental_token_families(id TEXT PRIMARY KEY,client_id TEXT NOT NULL,subject TEXT NOT NULL,generation INTEGER NOT NULL,revoked_at TEXT); INSERT INTO experimental_token_families VALUES('f','c','s',0,NULL)");
 const db={prepare:q=>({bind:(...a)=>({first:async()=>sql.prepare(q).get(...a)})})};
 const args={familyId:'f',clientId:'c',subject:'s',generation:0,now:'2026-11-29'};
 assert.equal(await revokeFamily(db,{...args,clientId:'wrong'}),undefined);
 assert.equal((await claimFamilyRotation(db,args)).generation,1);
 assert.equal(await claimFamilyRotation(db,args),undefined);
 assert.equal((await revokeFamily(db,args)).id,'f');
 assert.equal(await claimFamilyRotation(db,{...args,generation:1}),undefined);
 assert.equal((await revokeFamily(db,args)).id,'f');
 }finally{sql.close();}
});
