const encoder=new TextEncoder();
export async function deriveAttemptBucket({kind,identity,pepper}={}){
 if(!['client','network'].includes(kind)||typeof identity!=='string'||identity.length<1||identity.length>128||typeof pepper!=='string'||!/^[a-f0-9]{64}$/.test(pepper))return null;
 const key=await crypto.subtle.importKey('raw',encoder.encode(pepper),{name:'HMAC',hash:'SHA-256'},false,['sign']);
 const bytes=new Uint8Array(await crypto.subtle.sign('HMAC',key,encoder.encode(JSON.stringify(['service-rate-v1',kind,identity]))));
 return Array.from(bytes,b=>b.toString(16).padStart(2,'0')).join('');
}
export async function cleanupAttemptWindows({db,now=Date.now(),retentionMs=86400000,batchSize=500}={}){
 if(!Number.isSafeInteger(now)||now<0||!Number.isSafeInteger(retentionMs)||retentionMs<3600000||retentionMs>30*86400000||!Number.isSafeInteger(batchSize)||batchSize<1||batchSize>1000)return null;
 const result=await db.prepare('DELETE FROM sso_service_attempt_windows WHERE (bucket_key,window_start) IN (SELECT bucket_key,window_start FROM sso_service_attempt_windows WHERE window_start<? ORDER BY window_start,bucket_key LIMIT ?)').bind(now-retentionMs,batchSize).run();
 return result.success===true&&Number.isSafeInteger(result.meta?.changes)?result.meta.changes:null;
}
