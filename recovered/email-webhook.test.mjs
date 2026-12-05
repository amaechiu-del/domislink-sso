import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {createHmac} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {ingestEmailWebhook} from './email-webhook-ingestion.mjs';
const now=1800000000, key=Buffer.alloc(32,7);
const body=JSON.stringify({type:'email.delivered',data:{email_id:'12345678-1234-1234-1234-123456789abc',to:['private@example.test']}});
function fixture(t){
 const db=new DatabaseSync(':memory:');t.after(()=>db.close());
 db.exec(readFileSync(new URL('./email-webhook-candidate.sql',import.meta.url),'utf8'));
 const DB={prepare(sql){return {bind(...args){return {async run(){return {meta:{changes:Number(db.prepare(sql).run(...args).changes)}}},async first(){return db.prepare(sql).get(...args)}}}}}};
 const env={DB,EMAIL_WEBHOOK_FINGERPRINT_SECRET:'test-only-fingerprint-secret-32-bytes',RESEND_WEBHOOK_SECRET:'whsec_'+key.toString('base64')};
 function send(payload=body,ts=now,actual=payload){const id='msg_test';const sig=createHmac('sha256',key).update(id+'.'+ts+'.'+payload).digest('base64');return ingestEmailWebhook(env,new Headers({'svix-id':id,'svix-timestamp':String(ts),'svix-signature':'v1,'+sig}),actual,now);}
 return {db,send,count:()=>db.prepare('SELECT COUNT(*) n FROM central_email_webhook_events').get().n};
}
test('signed event persists redacted metadata',async t=>{const f=fixture(t);assert.equal((await f.send()).status,'recorded');assert.equal(f.count(),1);assert.ok(!JSON.stringify(f.db.prepare('SELECT * FROM central_email_webhook_events').all()).includes('private@example.test'));});
test('duplicate concurrent events persist once',async t=>{const f=fixture(t);assert.deepEqual((await Promise.all([f.send(),f.send()])).map(x=>x.status).sort(),['duplicate','recorded']);assert.equal(f.count(),1);});
test('conflicting event type rejected',async t=>{const f=fixture(t);await f.send();await assert.rejects(f.send(body.replace('email.delivered','email.bounced')),/webhook_replay_conflict/);assert.equal(f.count(),1);});
test('tampered body rejected',async t=>{const f=fixture(t);await assert.rejects(f.send(body,now,body+' '),/webhook_signature_invalid/);assert.equal(f.count(),0);});
test('expired timestamp rejected',async t=>{const f=fixture(t);await assert.rejects(f.send(body,now-301),/webhook_envelope_invalid/);assert.equal(f.count(),0);});
test('future timestamp rejected',async t=>{const f=fixture(t);await assert.rejects(f.send(body,now+301),/webhook_envelope_invalid/);assert.equal(f.count(),0);});
test('database failure propagates without success',async t=>{const f=fixture(t);f.db.exec("CREATE TRIGGER fail_insert BEFORE INSERT ON central_email_webhook_events BEGIN SELECT RAISE(ABORT,'test_failure'); END;");await assert.rejects(f.send(),/test_failure/);assert.equal(f.count(),0);});

test('same metadata but changed signed payload rejected',async t=>{const f=fixture(t);await f.send();await assert.rejects(f.send(body.replace('private@example.test','changed@example.test')),/webhook_replay_conflict/);assert.equal(f.count(),1);});
