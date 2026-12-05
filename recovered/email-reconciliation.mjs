// Verified service identity required upstream. Read-only; never resend.
export async function reviewEmailDelivery(db,identity,eventId){
 if(identity?.token_use!=='service'||identity.aud!=='domislink-email'||identity.scope!=='email:monitor'||typeof identity.client_id!=='string'||!/^[a-z0-9_-]{1,80}$/.test(identity.client_id)||identity.sub!=='service:'+identity.client_id)throw Error('email_forbidden');
 if(typeof eventId!=='string'||!/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(eventId))throw Error('email_invalid_event');
 const row=await db.prepare('SELECT q.status,r.provider_id FROM central_email_requests q LEFT JOIN central_email_receipts r ON r.event_id=q.event_id WHERE q.client_id=? AND q.event_id=?').bind(identity.client_id,eventId).first();
 if(!row)return null;
 if(!row.provider_id)return {event_id:eventId,status:row.status,delivery_events:[],review_required: ['submitting','uncertain'].includes(row.status)};
 const result=await db.prepare('SELECT event_type,COUNT(*) AS count FROM central_email_webhook_events WHERE provider_id=? GROUP BY event_type ORDER BY event_type LIMIT 6').bind(row.provider_id).all();
 return {event_id:eventId,status:row.status,delivery_events:result.results.map(({event_type,count})=>({event_type,count})),review_required:false};
}
