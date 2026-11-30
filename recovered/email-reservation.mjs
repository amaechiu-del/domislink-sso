import {authorizeEmail} from './email-contract.mjs';
import {submitEmail} from './resend-delivery.mjs';
async function digest(secret, value) {
 const key=await crypto.subtle.importKey('raw',new TextEncoder().encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);
 return Array.from(new Uint8Array(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(value))),b=>b.toString(16).padStart(2,'0')).join('');
}
// Internal only: identity verified upstream; policy and rendered template server-owned.
export async function reserveAndSubmit(env,identity,request,policy,render,fetcher=fetch) {
 const r=authorizeEmail(identity,request,policy);
 if(typeof env.EMAIL_HMAC_SECRET!=='string'||env.EMAIL_HMAC_SECRET.length<32||
 !Number.isSafeInteger(policy.recipient_limit)||policy.recipient_limit<1||policy.recipient_limit>100)
 throw Error('email_policy_unconfigured');
 const recipient=await digest(env.EMAIL_HMAC_SECRET,JSON.stringify(['recipient',r.recipient.toLowerCase()]));
 const message=await render(r.template,r.recipient);
 const fingerprint=await digest(env.EMAIL_HMAC_SECRET,JSON.stringify(['request',r.client_id,r.template,r.recipient,message.subject,message.text]));
 const id=crypto.randomUUID();
 const day=new Date().toISOString().slice(0,10);
 await env.DB.prepare('INSERT INTO central_email_requests(event_id,client_id,retry_key,fingerprint,recipient_digest,day_utc,application_limit,recipient_limit) VALUES(?,?,?,?,?,?,?,?)').bind(id,r.client_id,r.idempotency_key,fingerprint,recipient,day,r.daily_limit,policy.recipient_limit).run();
 const row=await env.DB.prepare('SELECT event_id,status,fingerprint FROM central_email_requests WHERE client_id=? AND retry_key=?').bind(r.client_id,r.idempotency_key).first();
 if(!row||row.fingerprint!==fingerprint)throw Error('email_reservation_conflict');
 const claim=await env.DB.prepare("UPDATE central_email_requests SET status='submitting' WHERE event_id=? AND status='reserved' RETURNING event_id").bind(row.event_id).first();
 if(!claim)return {event_id:row.event_id,status:'already_reserved'};
 let result;
 try {result=await submitEmail(env,{recipient:r.recipient,subject:message.subject,text:message.text,event_id:row.event_id},fetcher);}
 catch {result={status:'uncertain'};}
 if(result.status==='accepted') {
  if(typeof result.provider_id!=='string'||!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(result.provider_id))throw Error('email_invalid_provider_receipt');
  await env.DB.prepare('INSERT INTO central_email_receipts(event_id,provider_id) VALUES(?,?) ON CONFLICT(event_id) DO NOTHING').bind(row.event_id,result.provider_id).run();
  const receipt=await env.DB.prepare('SELECT provider_id FROM central_email_receipts WHERE event_id=?').bind(row.event_id).first();
  if(receipt?.provider_id!==result.provider_id)throw Error('email_provider_receipt_conflict');
 } else {
  const update=await env.DB.prepare("UPDATE central_email_requests SET status='uncertain' WHERE event_id=? AND status='submitting' RETURNING event_id").bind(row.event_id).first();
  if(!update){
   const current=await env.DB.prepare('SELECT status FROM central_email_requests WHERE event_id=?').bind(row.event_id).first();
   if(current?.status==='accepted')return {event_id:row.event_id,status:'accepted'};
  }
 }
 return {event_id:row.event_id,status:result.status};
}
