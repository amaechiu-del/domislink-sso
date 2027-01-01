import {clientGrantAllowed} from "./oauth-client-policy.mjs";
const audience='domislink-city', purpose='community-square-report', version='platform-reporting-v1';
const json=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{'Content-Type':'application/json','Cache-Control':'no-store'}});
const validSubject=s=>typeof s==='string'&&s.length>0&&s.length<=255;
const enabled=env=>env.SSO_PLATFORM_DIGITAL_ID_ENABLED==='true'&&env.DB&&['https://sso.domislink.com','https://sso-staging.domislink.com'].includes(env.SSO_ISSUER);
const approvedContact="(u.email_verified_at IS NOT NULL OR EXISTS(SELECT 1 FROM sso_verified_phones p WHERE p.user_id=u.id AND p.phone_e164=u.phone))";
const digest=async token=>btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(token))))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
export async function reporterStatus(env,request) {
 if(!enabled(env)||!request||request.audience!==audience||request.purpose!==purpose||!validSubject(request.subject)||!env.CITY_OIDC_CLIENT_ID)throw Error('Unavailable');
 const client=await env.DB.prepare('SELECT enabled,allowed_scopes FROM sso_clients WHERE client_id=? AND enabled=1').bind(env.CITY_OIDC_CLIENT_ID).first();
 if(!clientGrantAllowed(client,'openid'))throw Error('Unavailable');
 const row=await env.DB.prepare(`SELECT u.status AS user_status,d.status AS id_status, ${approvedContact} AS contact_verified FROM users u LEFT JOIN sso_platform_digital_ids d ON d.user_id=u.id WHERE u.id=?`).bind(request.subject).first();
 const status=effectiveStatus(row?.id_status,row?.user_status,row?.contact_verified);
 return {issuer:env.SSO_ISSUER,subject:request.subject,audience,purpose,registered:status==='active',status};
}
export async function citySubject(env,request){
 if(!enabled(env)||!request||request.audience!==audience||request.purpose!=='city-access-token'||!env.CITY_OIDC_CLIENT_ID||typeof request.token!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(request.token))throw Error('Unauthorized');
 const now=new Date().toISOString();
 const row=await env.DB.prepare("SELECT u.id,t.client_id,t.scope,c.enabled,c.allowed_scopes FROM sso_access_tokens t JOIN users u ON u.id=t.user_id JOIN sso_clients c ON c.client_id=t.client_id WHERE t.token_hash=? AND t.client_id=? AND c.enabled=1 AND t.revoked_at IS NULL AND t.expires_at>? AND u.status='active'").bind(await digest(request.token),env.CITY_OIDC_CLIENT_ID,now).first();
 if(!row||!validSubject(row.id)||!clientGrantAllowed(row,row.scope))throw Error('Unauthorized');
 return {issuer:env.SSO_ISSUER,subject:row.id,clientId:row.client_id,audience,purpose:'city-access-token'};
}
// Keep the account screen and private City authorization on the same effective status rules.
function effectiveStatus(idStatus,userStatus,contactVerified){
 if(!idStatus)return 'unregistered';
 if(idStatus==='revoked')return 'revoked';
 return idStatus==='active'&&userStatus==='active'&&Boolean(contactVerified)?'active':'suspended';
}
const safeHeaders={'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store','Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",'X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer'};
function page(heading,message,form='',status=200){
 // Only fixed copy and fixed forms are passed here, never stored identity values or raw errors.
 return new Response(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>DomisLink Digital ID</title><style>*{box-sizing:border-box}body{font:1rem/1.55 system-ui,sans-serif;background:#edf4f1;color:#18352b;max-width:38rem;margin:auto;padding:clamp(12px,4vw,24px);overflow-wrap:anywhere}main{background:white;border-radius:24px;padding:clamp(16px,5vw,24px)}h1{font-size:clamp(1.5rem,5vw,2rem);line-height:1.2}h2{font-size:1.15rem}.status{border-left:4px solid #174b3a;background:#edf4f1;padding:12px;border-radius:8px}fieldset{border:1px solid #507165;border-radius:12px;padding:12px;margin:1.3rem 0}legend{font-weight:700;padding:0 6px}label{display:flex;gap:12px;align-items:flex-start;padding:10px 0;min-height:48px;cursor:pointer}input[type=checkbox]{width:24px;height:24px;flex:0 0 24px;margin:2px 0;accent-color:#174b3a}button,a{display:inline-flex;align-items:center;min-height:48px;padding:12px;color:#174b3a}button{background:#d5eedf;border:1px solid #174b3a;border-radius:12px;font:inherit;font-weight:650;cursor:pointer;width:100%;justify-content:center}a:focus-visible,button:focus-visible,input:focus-visible{outline:3px solid #174b3a;outline-offset:3px}p{margin:1rem 0}</style></head><body><main><h1>DomisLink Digital ID</h1><section aria-labelledby="id-status"><h2 id="id-status" class="status">${heading}</h2><p>${message}</p></section><p>This is a registered DomisLink platform identity, not a national ID or professional verification. No identity number or contact details are made public. Registration does not verify the truth of a report.</p>${form}<p><a href="/account">Back to my account</a></p></main></body></html>`,{status,headers:safeHeaders});
}
function redirect(issuer,path,status){return new Response(null,{status,headers:{Location:issuer+path,'Cache-Control':'no-store','Referrer-Policy':'no-referrer'}});}
const registerForm='<form method="post" action="/digital-id/register"><fieldset><legend>Registration consent</legend><p>Community Square can check your registration status privately when you report. Your account login is not changed.</p><label for="register-consent"><input id="register-consent" name="consent" value="yes" type="checkbox" required><span>I agree to register my DomisLink identity for accountable local reporting.</span></label><button type="submit">Register my Digital ID</button></fieldset></form>';
const revokeForm='<form method="post" action="/digital-id/revoke"><fieldset><legend>Revoke registration</legend><p>Revocation disables new Community Square reporting using this ID. It does not delete your account, remove existing reports or sign you out. You cannot self-register again after revocation.</p><label for="revoke-consent"><input id="revoke-consent" name="consent" value="yes" type="checkbox" required><span>I understand the consequences and want to revoke this platform ID.</span></label><button type="submit">Revoke my platform ID</button></fieldset></form>';
const retryLink='<p><a href="/digital-id">Check my Digital ID status</a></p>';
const unavailable=()=>page('Status could not be confirmed','The identity service is temporarily unavailable. Check your status before trying again.',retryLink,503);
function accountPage(account){
 const status=effectiveStatus(account.status,'active',account.contact_verified);
 if(status==='active')return page('Active','Your registered DomisLink Digital ID is active. You may use it for Community Square reporting, subject to local rules.',revokeForm);
 if(status==='revoked')return page('Revoked','Your Digital ID has been revoked. New Community Square reporting is disabled. Your account remains separate; contact DomisLink support if you need a review.');
 if(status==='suspended')return page('Suspended',account.contact_verified?'Your registration is suspended. Contact DomisLink support for review. You may still revoke this ID.':'Your verified contact is no longer available. Verify your email or mobile phone through your account. You may still revoke this ID even without verified contact.',revokeForm);
 if(!account.contact_verified)return page('Verified contact required','Verify your email address or mobile phone using your DomisLink account before registration.');
 return page('Not registered','Register to participate in Community Square.',registerForm);
}
async function readAccount(env,hash){
 if(!hash)return null;
 return env.DB.prepare(`SELECT u.id,d.status, ${approvedContact} AS contact_verified FROM sso_sessions s JOIN users u ON u.id=s.user_id LEFT JOIN sso_platform_digital_ids d ON d.user_id=u.id WHERE s.token_hash=? AND s.expires_at>? AND u.status='active'`).bind(hash,new Date().toISOString()).first();
}
async function readConsent(request){
 const length=request.headers.get('Content-Length');
 if(length!==null&&(!/^\d+$/.test(length)||Number(length)>1024))return json({error:'too_large'},413);
 const reader=request.body?.getReader();if(!reader)return json({error:'consent_required'},400);
 let size=0,raw='';const decoder=new TextDecoder('utf-8',{fatal:true});
 try{for(;;){const {done,value}=await reader.read();if(done)break;size+=value.byteLength;if(size>1024){void reader.cancel().catch(()=>{});return json({error:'too_large'},413)}raw+=decoder.decode(value,{stream:true})}raw+=decoder.decode()}
 catch{return json({error:'invalid_form'},400)}finally{reader.releaseLock()}
 const fields=new URLSearchParams(raw);const entries=[...fields.entries()];
 if(entries.length!==1||entries[0][0]!=='consent'||entries[0][1]!=='yes')return json({error:'consent_required'},400);
 return null;
}
export async function platformDigitalId(request,env,{sessionHash}={}){
 const url=new URL(request.url),path=url.pathname;
 if(!['/digital-id','/digital-id/register','/digital-id/revoke'].includes(path))return null;
 if(!enabled(env)||url.origin!==env.SSO_ISSUER)return json({error:'not_found'},404);
 let hash,account;
 try{hash=await sessionHash?.(request);account=await readAccount(env,hash)}catch{return unavailable()}
 if(!account)return request.method==='GET'?redirect(env.SSO_ISSUER,'/account',302):json({error:'authentication_required'},401);
 if(path==='/digital-id'&&request.method==='GET')return accountPage(account);
 if(request.method!=='POST'||path==='/digital-id'||request.headers.get('Origin')!==env.SSO_ISSUER||request.headers.get('Sec-Fetch-Site')?.toLowerCase()==='cross-site'||!/^application\/x-www-form-urlencoded(?:\s*;|\s*$)/i.test(request.headers.get('Content-Type')||''))return json({error:'forbidden'},403);
 const invalid=await readConsent(request);if(invalid)return invalid;
 const registration=path.endsWith('/register');
 try{
  const now=new Date().toISOString();
  if(registration){
   if(!account.contact_verified)return page('Verified contact required','Verify your email address or mobile phone before registration.',retryLink,403);
   if(account.status&&account.status!=='active')return page('Registration not changed','A suspended or revoked Digital ID cannot be registered again through this form.',retryLink,409);
   const result=await env.DB.prepare(`INSERT INTO sso_platform_digital_ids(user_id,id,status,consent_version,registered_at,updated_at) SELECT u.id,?,'active',?,?,? FROM sso_sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>? AND u.status='active' AND ${approvedContact} ON CONFLICT(user_id) DO NOTHING`).bind(crypto.randomUUID(),version,now,now,hash,now).run();
   if(result?.success!==true||![0,1].includes(result.meta?.changes))return unavailable();
  }else{
   // Permit an authenticated owner to revoke even while the ID is suspended or a contact was lost.
   const result=await env.DB.prepare("UPDATE sso_platform_digital_ids SET status='revoked',updated_at=? WHERE user_id IN (SELECT u.id FROM sso_sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>? AND u.status='active') AND status IN ('active','suspended')").bind(now,hash,now).run();
   if(result?.success!==true||![0,1].includes(result.meta?.changes))return unavailable();
  }
  // Verify the actual state, not merely the D1 run resolving. Concurrent changes/session expiry
  // must not produce an optimistic claim; replay of a confirmed state remains harmless.
  const confirmed=await readAccount(env,hash);
  if(!confirmed)return page('Session ended','Sign in again and check the status before trying another change.',retryLink,401);
  const expected=registration?'active':'revoked';
  if(effectiveStatus(confirmed.status,'active',confirmed.contact_verified)!==expected)return page('Change not confirmed','Your Digital ID status changed or could not be confirmed. Review its current status before retrying.',retryLink,409);
  return redirect(env.SSO_ISSUER,'/digital-id',303);
 }catch{return unavailable()}
}
