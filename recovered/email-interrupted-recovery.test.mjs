import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import {quarantineInterruptedEmail} from './email-interrupted-recovery.mjs';
function fixture(t){
 const db=new DatabaseSync(':memory:');t.after(()=>db.close());
 for(const f of ['../migrations/0012_email_delivery.sql','../migrations/0013_email_receipts.sql'])db.exec(readFileSync(new URL(f,import.meta.url),'utf8'));
 const add=(id,minutes)=>{db.prepare('INSERT INTO central_email_requests(event_id,client_id,retry_key,fingerprint,recipient_digest,day_utc,application_limit,recipient_limit) VALUES(?,?,?,?,?,?,?,?)').run(id,'church',id,'fp',id,'2026-11-30',100,5);db.prepare("UPDATE central_email_requests SET status='submitting' WHERE event_id=?").run(id);db.prepare("UPDATE central_email_audit SET recorded_at=datetime('now',?) WHERE event_id=? AND status='submitting'").run('-'+minutes+' minutes',id);};
 const env={CENTRAL_EMAIL_RECOVERY_ENABLED:'true',DB:{prepare(sql){return {async run(){return {meta:{changes:Number(db.prepare(sql).run().changes)}}}}}}};
 return {db,add,env};
}
test('disabled recovery does not access database',async()=>assert.deepEqual(await quarantineInterruptedEmail({DB:{prepare(){assert.fail('database accessed')}}}),{enabled:false,quarantined:0}));
test('stale only and idempotent audit',async t=>{const {db,add,env}=fixture(t);add('old',31);add('fresh',29);assert.deepEqual(await quarantineInterruptedEmail(env),{enabled:true,quarantined:1});assert.equal((await quarantineInterruptedEmail(env)).quarantined,0);assert.equal(db.prepare("SELECT status FROM central_email_requests WHERE event_id='fresh'").get().status,'submitting');assert.equal(db.prepare("SELECT COUNT(*) n FROM central_email_audit WHERE status='uncertain'").get().n,1);});
test('bounded batches',async t=>{const {add,env}=fixture(t);for(let i=0;i<51;i++)add('id'+i,31);assert.equal((await quarantineInterruptedEmail(env)).quarantined,50);assert.equal((await quarantineInterruptedEmail(env)).quarantined,1);});
test('audit failure rolls back',async t=>{const {db,add,env}=fixture(t);add('old',31);db.exec("CREATE TRIGGER fail_audit BEFORE INSERT ON central_email_audit WHEN NEW.status='uncertain' BEGIN SELECT RAISE(ABORT,'audit_failure'); END;");await assert.rejects(quarantineInterruptedEmail(env),/audit_failure/);assert.equal(db.prepare("SELECT status FROM central_email_requests WHERE event_id='old'").get().status,'submitting');});
