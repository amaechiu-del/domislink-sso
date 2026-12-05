import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
test('receipt guards on minimal isolated schema',t=>{
 const db=new DatabaseSync(':memory:');t.after(()=>db.close());
 db.exec("CREATE TABLE central_email_requests(event_id TEXT PRIMARY KEY,status TEXT,client_id TEXT,day_utc TEXT); CREATE TABLE central_email_audit(event_id TEXT,status TEXT,recorded_at TEXT); INSERT INTO central_email_requests VALUES('e','submitting','test','2026-11-29');");
 db.exec(readFileSync(new URL('./../migrations/0013_email_receipts.sql',import.meta.url),'utf8'));
 assert.throws(()=>db.exec("UPDATE central_email_requests SET status='accepted'"),/email_receipt_required/);
 db.exec("INSERT INTO central_email_receipts(event_id,provider_id) VALUES('e','p')");
 assert.equal(db.prepare('SELECT status FROM central_email_requests').get().status,'accepted');
 assert.throws(()=>db.exec("UPDATE central_email_receipts SET provider_id='q'"),/email_receipt_immutable/);
 assert.throws(()=>db.exec('DELETE FROM central_email_receipts'),/email_receipt_immutable/);
});
