const events=new Set(['credential_created','credential_rotated','credential_revoked','token_issued','token_denied']);
export async function recordServiceAudit({db,clientId,eventType,now=Date.now()}={}){
 if(typeof clientId!=='string'||!/^[A-Za-z0-9_-]{1,128}$/.test(clientId)||!events.has(eventType)||!Number.isSafeInteger(now)||now<0)return false;
 const result=await db.prepare('INSERT INTO sso_service_audit(event_id,client_id,event_type,occurred_at) VALUES(?,?,?,?)').bind(crypto.randomUUID(),clientId,eventType,now).run();
 return result.success===true&&result.meta?.changes===1;
}
