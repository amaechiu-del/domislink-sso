import {test} from 'node:test';
import assert from 'node:assert/strict';
import {submitEmail} from './resend-delivery.mjs';
const env={RESEND_API_KEY:'re_test_only'};
const message={recipient:'user@example.test',subject:'Notice',text:'Test',event_id:'12345678-1234-1234-1234-123456789abc'};
test('fixed endpoint, sender and retry key',async()=>{
 const result=await submitEmail(env,message,async(url,options)=>{
 assert.equal(url,'https://api.resend.com/emails');
 assert.equal(options.redirect,'manual');
 assert.equal(options.headers['Idempotency-Key'],'domislink-email/'+message.event_id);
 const body=JSON.parse(options.body);
 assert.equal(body.from,'DomisLink <no-reply@domislink.com>');
 assert.deepEqual(body.tags,[{name:'domislink_event_id',value:message.event_id}]);
 return Response.json({id:message.event_id});
 });
 // Assertions inside fetch are caught by adapter, so acceptance also proves them.
 assert.deepEqual(result,{status:'accepted',provider_id:message.event_id});
});
test('missing key rejects before network',async()=>assert.rejects(submitEmail({},message,()=>{throw Error('unexpected network')}),/unconfigured/));
test('header injection rejected',async()=>assert.rejects(submitEmail(env,{...message,subject:'a\r\nb'},()=>{throw Error('unexpected network')}),/invalid_message/));
test('network failure is uncertain',async()=>assert.deepEqual(await submitEmail(env,message,async()=>{throw Error('network')}),{status:'uncertain'}));
test('provider failure is uncertain',async()=>assert.deepEqual(await submitEmail(env,message,async()=>new Response('secret',{status:503})),{status:'uncertain',http_status:503}));
test('invalid success response is uncertain',async()=>assert.deepEqual(await submitEmail(env,message,async()=>Response.json({})),{status:'uncertain'}));
