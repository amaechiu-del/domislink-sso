// Internal verifier. Persist event ID uniquely before applying any side effect.
export async function verifyEmailWebhook(headers,body,secret,now=Math.floor(Date.now()/1000)){
 if(typeof body!=='string'||new TextEncoder().encode(body).length>262144)throw Error('webhook_body_invalid');
 const id=headers.get('svix-id'), ts=headers.get('svix-timestamp'), sig=headers.get('svix-signature');
 if(!id||!/^[A-Za-z0-9_-]{1,128}$/.test(id)||!ts||!/^\d{1,12}$/.test(ts)||Math.abs(now-Number(ts))>300||!sig||sig.length>4096)throw Error('webhook_envelope_invalid');
 if(typeof secret!=='string'||!secret.startsWith('whsec_'))throw Error('webhook_secret_invalid');
 const raw=Uint8Array.from(atob(secret.slice(6)),c=>c.charCodeAt(0));
 if(raw.length<32)throw Error('webhook_secret_invalid');
 const key=await crypto.subtle.importKey('raw',raw,{name:'HMAC',hash:'SHA-256'},false,['verify']);
 const data=new TextEncoder().encode(id+'.'+ts+'.'+body);
 let valid=false;
 for(const candidate of sig.split(' ').slice(0,16)){
  if(!candidate.startsWith('v1,'))continue;
  try {if(await crypto.subtle.verify('HMAC',key,Uint8Array.from(atob(candidate.slice(3)),c=>c.charCodeAt(0)),data))valid=true;}catch{}
 }
 if(!valid)throw Error('webhook_signature_invalid');
 const event=JSON.parse(body);
 const provider_id=event?.data?.email_id;
 if(typeof provider_id!=='string'||!/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(provider_id))throw Error('webhook_provider_id_invalid');
 if(!['email.sent','email.delivered','email.bounced','email.complained','email.delivery_delayed','email.failed'].includes(event.type))throw Error('webhook_event_unsupported');
 return {event_id:id,provider_id,type:event.type};
}
