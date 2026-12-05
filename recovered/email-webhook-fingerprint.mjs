export async function webhookFingerprint(secret,body){
 if(typeof secret!=='string'||secret.length<32)throw Error('webhook_fingerprint_unconfigured');
 if(typeof body!=='string'||new TextEncoder().encode(body).length>262144)throw Error('webhook_body_invalid');
 const key=await crypto.subtle.importKey('raw',new TextEncoder().encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);
 const bytes=await crypto.subtle.sign('HMAC',key,new TextEncoder().encode('domislink:webhook:v1:'+body));
 return Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,'0')).join('');
}
