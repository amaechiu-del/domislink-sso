import {test} from 'node:test';
import assert from 'node:assert/strict';
import {receiptCorrelation} from './email-receipt-correlation.mjs';
const id='11111111-1111-1111-1111-111111111111', provider='22222222-2222-2222-2222-222222222222';
const event={type:'email.sent',data:{email_id:provider,tags:{domislink_event_id:id}}};
test('extract provider correlation from sent event',()=>assert.deepEqual(receiptCorrelation(event),{event_id:id,provider_id:provider}));
test('reject unrelated event and malformed correlation',()=>{for(const value of [null,{...event,type:'email.received'},{...event,data:{email_id:provider}},{...event,data:{email_id:'bad',tags:{domislink_event_id:id}}}])assert.equal(receiptCorrelation(value),null);});
