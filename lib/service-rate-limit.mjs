export async function consumeServiceAttempt({db,bucketKey,now=Date.now(),limit=10,windowMs=60000}={}){
 if(typeof bucketKey!=='string'||!/^[a-f0-9]{64}$/.test(bucketKey)||!Number.isSafeInteger(now)||now<0||!Number.isSafeInteger(limit)||limit<1||limit>1000||!Number.isSafeInteger(windowMs)||windowMs<1000||windowMs>3600000)return {allowed:false};
 const start=Math.floor(now/windowMs)*windowMs;
 try{
 const row=await db.prepare('INSERT INTO sso_service_attempt_windows(bucket_key,window_start,attempts) VALUES(?,?,1) ON CONFLICT(bucket_key,window_start) DO UPDATE SET attempts=attempts+1 WHERE attempts<? RETURNING attempts').bind(bucketKey,start,limit).first();
 return {allowed:!!row&&Number.isSafeInteger(row.attempts)&&row.attempts<=limit,retryAfterSeconds:Math.ceil((start+windowMs-now)/1000)};
 }catch{return {allowed:false};}
}
