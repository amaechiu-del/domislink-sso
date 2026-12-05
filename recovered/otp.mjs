// Internal challenge engine. Caller must authenticate subject and authorize recipient.
async function digest(secret, fields) {
 if(typeof secret!=='string'||secret.length<32) throw Error('otp_secret_unconfigured');
 const enc=new TextEncoder();
 const key=await crypto.subtle.importKey('raw',enc.encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);
 return Array.from(new Uint8Array(await crypto.subtle.sign('HMAC',key,enc.encode(JSON.stringify(fields)))),b=>b.toString(16).padStart(2,'0')).join('');
}
function validate(subject,purpose,recipient){
 if(typeof subject!=='string'||!subject||subject.length>200||!['verification','recovery'].includes(purpose)||typeof recipient!=='string'||recipient.length>254||!/^\S+@\S+\.\S+$/.test(recipient))throw Error('otp_invalid_binding');
}
export async function issueOtp(env,{subject,purpose,recipient},now=Math.floor(Date.now()/1000)){
 validate(subject,purpose,recipient);
 const id=crypto.randomUUID(), random=new Uint32Array(1);
 do {crypto.getRandomValues(random);} while(random[0]>=4294000000);
 const code=String(random[0]%1000000).padStart(6,'0');
 const rd=await digest(env.EMAIL_OTP_HMAC_SECRET,['recipient',recipient.toLowerCase()]);
 const cd=await digest(env.EMAIL_OTP_HMAC_SECRET,['otp',id,subject,purpose,rd,code]);
 await env.DB.prepare('INSERT INTO central_email_otp_challenges(challenge_id,subject_id,purpose,recipient_digest,code_digest,issued_at,expires_at) VALUES(?,?,?,?,?,?,?)').bind(id,subject,purpose,rd,cd,now,now+600).run();
 return {challenge_id:id,code,expires_at:now+600}; // Internal only; never return code to browser.
}
export async function verifyOtp(env,{challenge_id,subject,purpose,recipient,code},now=Math.floor(Date.now()/1000)){
 validate(subject,purpose,recipient);
 if(typeof code!=='string'||!/^\d{6}$/.test(code)||typeof challenge_id!=='string'||! /^[0-9a-f-]{36}$/.test(challenge_id))return false;
 const rd=await digest(env.EMAIL_OTP_HMAC_SECRET,['recipient',recipient.toLowerCase()]);
 const cd=await digest(env.EMAIL_OTP_HMAC_SECRET,['otp',challenge_id,subject,purpose,rd,code]);
 const row=await env.DB.prepare('UPDATE central_email_otp_challenges SET attempts=attempts+1, consumed_at=CASE WHEN code_digest=? THEN ? ELSE NULL END WHERE challenge_id=? AND subject_id=? AND purpose=? AND recipient_digest=? AND consumed_at IS NULL AND attempts<5 AND issued_at<=? AND expires_at>? RETURNING consumed_at').bind(cd,now,challenge_id,subject,purpose,rd,now,now).first();
 return row?.consumed_at===now;
}
