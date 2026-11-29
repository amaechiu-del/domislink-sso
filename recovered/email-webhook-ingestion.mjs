import {verifyEmailWebhook} from './email-webhook.mjs';
// Internal handler: HTTP caller must enforce streaming body size limits.
export async function ingestEmailWebhook(env,headers,body,now){
 const e=await verifyEmailWebhook(headers,body,env.RESEND_WEBHOOK_SECRET,now);
 const result=await env.DB.prepare("INSERT INTO central_email_webhook_events(event_id,provider_id,event_type) VALUES(?,?,?) ON CONFLICT(event_id) DO NOTHING").bind(e.event_id,e.provider_id,e.type).run();
 const stored=await env.DB.prepare("SELECT provider_id,event_type FROM central_email_webhook_events WHERE event_id=?").bind(e.event_id).first();
 if(!stored||stored.provider_id!==e.provider_id||stored.event_type!==e.type)throw Error('webhook_replay_conflict');
 return {status:result.meta?.changes===1?'recorded':'duplicate'};
}
