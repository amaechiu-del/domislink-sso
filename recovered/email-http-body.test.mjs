import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readEmailWebhookBody} from './email-http-body.mjs';
const req=(body,headers={})=>new Request('https://example.test',{method:'POST',body,headers});
test('preserves signed UTF-8 body',async()=>{const body='\ufeff{"text":"é"}\n';assert.equal(await readEmailWebhookBody(req(body)),body);});
test('rejects oversized declared body',async()=>{await assert.rejects(readEmailWebhookBody(req('x',{'content-length':'262145'})),/webhook_body_invalid/);});
test('rejects oversized actual body',async()=>{await assert.rejects(readEmailWebhookBody(req('x'.repeat(262145))),/webhook_body_invalid/);});
test('rejects malformed UTF-8',async()=>{await assert.rejects(readEmailWebhookBody(req(new Uint8Array([255]))));});
