// Internal scheduled maintenance only. Never calls the provider or resends.
export async function quarantineInterruptedEmail(env){
 if(env.CENTRAL_EMAIL_RECOVERY_ENABLED!=='true'||!env.DB)return {enabled:false,quarantined:0};
 const result=await env.DB.prepare("UPDATE central_email_requests SET status='uncertain' WHERE status='submitting' AND event_id IN (SELECT event_id FROM central_email_interrupted WHERE submitting_at <= datetime('now','-30 minutes') ORDER BY submitting_at,event_id LIMIT 50)").run();
 return {enabled:true,quarantined:result.meta.changes};
}
