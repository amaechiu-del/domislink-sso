// Internal candidate: call only after authenticated provider event verification.
// Never accept an event identifier supplied separately by an HTTP caller.
export function receiptCorrelation(event){
 const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
 if(event?.type!=='email.sent'||!uuid.test(event.data?.email_id??'')||!uuid.test(event.data?.tags?.domislink_event_id??''))return null;
 return Object.freeze({event_id:event.data.tags.domislink_event_id,provider_id:event.data.email_id});
}
