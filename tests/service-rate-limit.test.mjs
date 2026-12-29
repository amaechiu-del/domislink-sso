import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import {consumeServiceAttempt} from '../lib/service-rate-limit.mjs';
test('bounded counters deny excess attempts and reset next window',async()=>{
 const sql=new DatabaseSync(':memory:');
 try{
 sql.exec(readFileSync(new URL('../proposals/service-rate-limit.sql',import.meta.url),'utf8'));
 const db={prepare:q=>({bind:(...args)=>({first:async()=>sql.prepare(q).get(...args)})})};
 const args={db,bucketKey:'ab'.repeat(32),now:1000,limit:2};
 assert.equal((await consumeServiceAttempt(args)).allowed,true);
 assert.equal((await consumeServiceAttempt(args)).allowed,true);
 assert.equal((await consumeServiceAttempt(args)).allowed,false);
 assert.equal((await consumeServiceAttempt({...args,now:60000})).allowed,true);
 assert.equal((await consumeServiceAttempt({...args,bucketKey:'invalid'})).allowed,false);
 assert.equal((await consumeServiceAttempt({...args,db:null})).allowed,false);
 }finally{sql.close();}
});
