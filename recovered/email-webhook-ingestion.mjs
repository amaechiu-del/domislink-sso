import {verifyEmailWebhook} from './email-webhook.mjs';
import {receiptCorrelation} from './email-receipt-correlation.mjs';
import {webhookFingerprint} from './email-webhook-fingerprint.mjs';
// Internal handler: HTTP caller must enforce streaming body size limits.
export async function ingestEmailWebhook(env,headers,body,now){
 const e=await verifyEmailWebhook(headers,body,env.RESEND_WEBHOOK_SECRET,now);
 const fingerprint=await webhookFingerprint(env.EMAIL_WEBHOOK_FINGERPRINT_SECRET,body);
 // Candidate schema must be installed before enabling reconciliation.
 const correlation=env.CENTRAL_EMAIL_RECONCILIATION_ENABLED==='true'?receiptCorrelation(JSON.parse(body)):null;
 const result=correlation?await env.DB.prepare("INSERT INTO central_email_webhook_events(event_id,provider_id,event_type,fingerprint,reservation_id) VALUES(?,?,?,?,?) ON CONFLICT(event_id) DO NOTHING").bind(e.event_id,e.provider_id,e.type,fingerprint,correlation.event_id).run():await env.DB.prepare("INSERT INTO central_email_webhook_events(event_id,provider_id,event_type,fingerprint) VALUES(?,?,?,?) ON CONFLICT(event_id) DO NOTHING").bind(e.event_id,e.provider_id,e.type,fingerprint).run();
 const stored=await env.DB.prepare("SELECT provider_id,event_type,fingerprint FROM central_email_webhook_events WHERE event_id=?").bind(e.event_id).first();
 if(!stored||stored.provider_id!==e.provider_id||stored.event_type!==e.type||stored.fingerprint!==fingerprint)throw Error('webhook_replay_conflict');
 return {status:result.meta?.changes===1?'recorded':'duplicate'};
}
