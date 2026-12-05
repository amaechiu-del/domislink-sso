import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import {createHmac} from 'node:crypto';
import {ingestEmailWebhook} from './email-webhook-ingestion.mjs';
const id='11111111-1111-1111-1111-111111111111', provider='22222222-2222-2222-2222-222222222222', key=Buffer.alloc(32,7), now=1796000000;
function fixture(t){
 const db=new DatabaseSync(':memory:');t.after(()=>db.close());
 for(const f of ['../migrations/0012_email_delivery.sql','../migrations/0013_email_receipts.sql','email-late-receipt-candidate.sql','email-webhook-candidate.sql','email-webhook-reconcile-candidate.sql'])db.exec(readFileSync(new URL(f,import.meta.url),'utf8'));
 db.prepare('INSERT INTO central_email_requests(event_id,client_id,retry_key,fingerprint,recipient_digest,day_utc,application_limit,recipient_limit) VALUES(?,?,?,?,?,?,?,?)').run(id,'church','retry','fp','digest','2026-11-30',100,5);
 db.exec("UPDATE central_email_requests SET status='submitting'; UPDATE central_email_requests SET status='uncertain'");
 const env={CENTRAL_EMAIL_RECONCILIATION_ENABLED:'true',RESEND_WEBHOOK_SECRET:'whsec_'+key.toString('base64'),EMAIL_WEBHOOK_FINGERPRINT_SECRET:'x'.repeat(32),DB:{prepare(sql){return {bind(...args){return {async run(){return {meta:{changes:Number(db.prepare(sql).run(...args).changes)}}},async first(){return db.prepare(sql).get(...args)}}}}}}};
 const send=(eventId='evt1',p=provider,valid=true)=>{const body=JSON.stringify({type:'email.sent',data:{email_id:p,tags:{domislink_event_id:id}}});const sig=createHmac('sha256',valid?key:Buffer.alloc(32,8)).update(eventId+'.'+now+'.'+body).digest('base64');return ingestEmailWebhook(env,new Headers({'svix-id':eventId,'svix-timestamp':String(now),'svix-signature':'v1,'+sig}),body,now);};
 return {db,env,send};
}
test('signed receipt resolves uncertain and duplicate is harmless',async t=>{const {db,send}=fixture(t);assert.equal((await send()).status,'recorded');assert.equal((await send()).status,'duplicate');assert.equal(db.prepare('SELECT status FROM central_email_requests').get().status,'accepted');assert.equal(db.prepare('SELECT COUNT(*) n FROM central_email_receipts').get().n,1);});
test('invalid signature has no side effects',async t=>{const {db,send}=fixture(t);await assert.rejects(send('evt1',provider,false),/signature_invalid/);assert.equal(db.prepare('SELECT COUNT(*) n FROM central_email_webhook_events').get().n,0);});
test('conflicting receipt rolls back event',async t=>{const {db,send}=fixture(t);await send();await assert.rejects(send('evt2','33333333-3333-3333-3333-333333333333'),/email_correlation_conflict/);assert.equal(db.prepare('SELECT COUNT(*) n FROM central_email_webhook_events').get().n,1);});
test('audit failure rolls back entire webhook',async t=>{const {db,send}=fixture(t);db.exec("CREATE TRIGGER fail_audit BEFORE INSERT ON central_email_audit WHEN NEW.status='accepted' BEGIN SELECT RAISE(ABORT,'audit_failure'); END;");await assert.rejects(send(),/audit_failure/);for(const table of ['central_email_webhook_events','central_email_receipts'])assert.equal(db.prepare('SELECT COUNT(*) n FROM '+table).get().n,0);});
test('disabled reconciliation records event without receipt',async t=>{const {db,env,send}=fixture(t);env.CENTRAL_EMAIL_RECONCILIATION_ENABLED='false';await send();assert.equal(db.prepare('SELECT COUNT(*) n FROM central_email_receipts').get().n,0);});
