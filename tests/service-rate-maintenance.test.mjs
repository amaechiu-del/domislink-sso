import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import {deriveAttemptBucket,cleanupAttemptWindows} from '../lib/service-rate-maintenance.mjs';
test('bucket identifiers are keyed and domain separated',async()=>{
 const args={kind:'client',identity:'social',pepper:'ab'.repeat(32)};
 const key=await deriveAttemptBucket(args);
 assert.match(key,/^[a-f0-9]{64}$/);
 assert.equal(await deriveAttemptBucket(args),key);
 assert.notEqual(await deriveAttemptBucket({...args,kind:'network'}),key);
 assert.notEqual(await deriveAttemptBucket({...args,pepper:'cd'.repeat(32)}),key);
 assert.equal(await deriveAttemptBucket({...args,pepper:'bad'}),null);
});
test('cleanup deletes only bounded expired records',async()=>{
 const sql=new DatabaseSync(':memory:');
 try{
 sql.exec(readFileSync(new URL('../proposals/service-rate-limit.sql',import.meta.url),'utf8'));
 for(const t of [0,1000,90000000])sql.prepare('INSERT INTO sso_service_attempt_windows VALUES(?,?,?)').run('ab'.repeat(32),t,1);
 const db={prepare:q=>({bind:(...args)=>({run:async()=>({success:true,meta:{changes:Number(sql.prepare(q).run(...args).changes)}})})})};
 const args={db,now:90000000,batchSize:1};
 assert.equal(await cleanupAttemptWindows(args),1);
 assert.equal(await cleanupAttemptWindows(args),1);
 assert.equal(await cleanupAttemptWindows(args),0);
 assert.equal(sql.prepare('SELECT window_start FROM sso_service_attempt_windows').get().window_start,90000000);
 }finally{sql.close();}
});
