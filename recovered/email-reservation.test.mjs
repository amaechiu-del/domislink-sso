import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import {reserveAndSubmit} from './email-reservation.mjs';
function fixture(){
 const db=new DatabaseSync(':memory:');
 db.exec(readFileSync(new URL('./../migrations/0012_email_delivery.sql',import.meta.url),'utf8'));
 db.exec(readFileSync(new URL('./../migrations/0013_email_receipts.sql',import.meta.url),'utf8'));
 const DB={prepare(sql){return {bind(...args){return {async run(){return {meta:{changes:Number(db.prepare(sql).run(...args).changes)}}},async first(){return db.prepare(sql).get(...args)??null}}}}}};
 const env={DB,EMAIL_HMAC_SECRET:'test-only-secret-not-for-production-123',RESEND_API_KEY:'re_test_only'};
 const identity={token_use:'service',client_id:'church',scope:'email:send'};
 const policy={client_id:'church',enabled:true,templates:['notice'],daily_limit:2,recipient_limit:1};
 const request={template:'notice',recipient:'user@example.test',idempotency_key:'retry-key-12345678'};
 let calls=0;
 const send=(r=request,p=policy,fetcher=async()=>{calls++;return Response.json({id:'12345678-1234-1234-1234-123456789abc'})})=>reserveAndSubmit(env,identity,r,p,async()=>({subject:'Notice',text:'Test'}),fetcher);
 return {db,send,request,policy,calls:()=>calls};
}
test('concurrent identical requests send once',async()=>{const f=fixture();await Promise.all([f.send(),f.send()]);assert.equal(f.calls(),1);assert.equal(f.db.prepare('SELECT COUNT(*) n FROM central_email_requests').get().n,1);});
test('changed retry rejected',async()=>{const f=fixture();await f.send();await assert.rejects(f.send({...f.request,recipient:'other@example.test'}),/email_retry_conflict/);assert.equal(f.calls(),1);});
test('recipient quota rejects new retry',async()=>{const f=fixture();await f.send();await assert.rejects(f.send({...f.request,idempotency_key:'retry-key-87654321'}),/email_recipient_quota/);});
test('application quota rejects distinct recipient',async()=>{const f=fixture();const p={...f.policy,daily_limit:1};await f.send(f.request,p);await assert.rejects(f.send({...f.request,recipient:'other@example.test',idempotency_key:'retry-key-87654321'},p),/email_application_quota/);});
test('audit failure rolls back reservation',async()=>{const f=fixture();f.db.exec("CREATE TRIGGER test_fail BEFORE INSERT ON central_email_audit BEGIN SELECT RAISE(ABORT,'audit_failure'); END;");await assert.rejects(f.send(),/audit_failure/);assert.equal(f.db.prepare('SELECT COUNT(*) n FROM central_email_requests').get().n,0);assert.equal(f.calls(),0);});
test('audit and reservation exclude plaintext recipient',async()=>{const f=fixture();await f.send();const rows=f.db.prepare('SELECT * FROM central_email_requests').all();assert.match(rows[0].recipient_digest,/^[a-f0-9]{64}$/);assert.ok(!JSON.stringify(rows).includes(f.request.recipient));assert.equal(f.db.prepare('SELECT COUNT(*) n FROM central_email_audit').get().n,3);});
test('uncertain submission never blindly retries',async()=>{const f=fixture();const result=await f.send(f.request,f.policy,async()=>{throw Error('network');});assert.equal(result.status,'uncertain');await f.send();assert.equal(f.calls(),0);});

test('provider receipt and accepted state persist together',async()=>{const f=fixture();const r=await f.send();assert.equal(r.status,'accepted');assert.equal(f.db.prepare('SELECT provider_id FROM central_email_receipts WHERE event_id=?').get(r.event_id).provider_id,'12345678-1234-1234-1234-123456789abc');assert.equal(f.db.prepare('SELECT status FROM central_email_requests WHERE event_id=?').get(r.event_id).status,'accepted');});
test('receipt audit failure rolls back acceptance and prevents resend',async()=>{const f=fixture();f.db.exec("CREATE TRIGGER test_fail_accept BEFORE INSERT ON central_email_audit WHEN NEW.status='accepted' BEGIN SELECT RAISE(ABORT,'accept_audit_failure'); END;");await assert.rejects(f.send(),/accept_audit_failure/);assert.equal(f.db.prepare('SELECT COUNT(*) n FROM central_email_receipts').get().n,0);assert.equal(f.db.prepare('SELECT COUNT(*) n FROM central_email_interrupted').get().n,1);await f.send();assert.equal(f.calls(),1);});
