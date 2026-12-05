import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import {issueAndDeliverOtp} from './otp-email-workflow.mjs';
function fixture(t){
 const db=new DatabaseSync(':memory:');t.after(()=>db.close());
 for(const file of ['email-otp-challenge-candidate.sql','../migrations/0012_email_delivery.sql','../migrations/0013_email_receipts.sql'])db.exec(readFileSync(new URL(file,import.meta.url),'utf8'));
 const env={CENTRAL_IDENTITY_EMAIL_ENABLED:'true',IDENTITY_EMAIL_DAILY_LIMIT:'100',IDENTITY_EMAIL_RECIPIENT_LIMIT:'5',EMAIL_OTP_HMAC_SECRET:'test-only-otp-secret-123456789012345',EMAIL_HMAC_SECRET:'test-only-email-secret-123456789012345',RESEND_API_KEY:'re_test_only',DB:{prepare(sql){return {bind(...args){return {async run(){return {meta:{changes:Number(db.prepare(sql).run(...args).changes)}}},async first(){return db.prepare(sql).get(...args)}}}}}}};
 return {db,env,binding:{subject:'alice',purpose:'verification',recipient:'alice@example.test'}};
}
test('persist before provider call and redact code',async t=>{
 const {db,env,binding}=fixture(t);
 const result=await issueAndDeliverOtp(env,binding,async()=>{
 assert.equal(db.prepare('SELECT COUNT(*) n FROM central_email_otp_challenges').get().n,1);
 return Response.json({id:'12345678-1234-1234-1234-123456789abc'});
 });
 assert.equal(result.delivery_status,'accepted');
 assert.deepEqual(Object.keys(result).sort(),['challenge_id','delivery_status','expires_at']);
 assert.equal(db.prepare('SELECT COUNT(*) n FROM central_email_receipts').get().n,1);
});
test('provider failure is uncertain and immediate retry is blocked',async t=>{
 const {db,env,binding}=fixture(t);let calls=0;
 const fetcher=async()=>{calls++;throw Error('network');};
 const result=await issueAndDeliverOtp(env,binding,fetcher);
 assert.equal(result.delivery_status,'uncertain');
 await assert.rejects(issueAndDeliverOtp(env,binding,fetcher),/otp_cooldown/);
 assert.equal(calls,1);
 assert.equal(db.prepare('SELECT COUNT(*) n FROM central_email_receipts').get().n,0);
});
test('disabled policy prevents persistence and provider calls',async t=>{
 const {db,env,binding}=fixture(t);env.CENTRAL_IDENTITY_EMAIL_ENABLED='false';
 await assert.rejects(issueAndDeliverOtp(env,binding,async()=>{assert.fail('provider called');}),/central_identity_email_disabled/);
 assert.equal(db.prepare('SELECT COUNT(*) n FROM central_email_otp_challenges').get().n,0);
});
