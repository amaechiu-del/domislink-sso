import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {createHmac} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {emailWebhookHttp} from './email-webhook-http.mjs';
test('HTTP webhook acceptance and failure paths',async t=>{
 const db=new DatabaseSync(':memory:');t.after(()=>db.close());
 db.exec(readFileSync(new URL('./email-webhook-candidate.sql',import.meta.url),'utf8'));
 const key=Buffer.alloc(32,7);
 const env={RESEND_WEBHOOK_SECRET:'whsec_'+key.toString('base64'),EMAIL_WEBHOOK_FINGERPRINT_SECRET:'test-only-fingerprint-secret-32-bytes',DB:{prepare(sql){return {bind(...args){return {async run(){return {meta:{changes:Number(db.prepare(sql).run(...args).changes)}}},async first(){return db.prepare(sql).get(...args)}}}}}}};
 const body=JSON.stringify({type:'email.delivered',data:{email_id:'12345678-1234-1234-1234-123456789abc'}});
 function req(payload=body,id='msg_test',tamper=false){const ts=Math.floor(Date.now()/1000);const sig=createHmac('sha256',key).update(id+'.'+ts+'.'+payload).digest('base64');return new Request('https://example.test/webhook',{method:'POST',headers:{'svix-id':id,'svix-timestamp':String(ts),'svix-signature':'v1,'+sig},body:tamper?payload+' ':payload});}
 assert.equal((await emailWebhookHttp(new Request('https://example.test'),env)).status,405);
 assert.equal((await emailWebhookHttp(req(),{})).status,503);
 assert.equal((await emailWebhookHttp(req(body,'msg_test',true),env)).status,400);
 assert.equal((await emailWebhookHttp(req(),env)).status,200);
 assert.equal((await emailWebhookHttp(req(),env)).status,200);
 assert.equal((await emailWebhookHttp(req(body+' '),env)).status,409);
 db.exec("CREATE TRIGGER fail_insert BEFORE INSERT ON central_email_webhook_events BEGIN SELECT RAISE(ABORT,'test_failure'); END;");
 assert.equal((await emailWebhookHttp(req(body,'msg_new'),env)).status,503);
 assert.equal(db.prepare('SELECT COUNT(*) n FROM central_email_webhook_events').get().n,1);
});
