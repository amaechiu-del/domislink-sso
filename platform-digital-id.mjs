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
 const status=!row?.id_status?'unregistered':row.id_status==='revoked'?'revoked':row.user_status!=='active'||!row.contact_verified||row.id_status==='suspended'?'suspended':'active';
 return {issuer:env.SSO_ISSUER,subject:request.subject,audience,purpose,registered:status==='active',status};
}
export async function citySubject(env,request){
 if(!enabled(env)||!request||request.audience!==audience||request.purpose!=='city-access-token'||!env.CITY_OIDC_CLIENT_ID||typeof request.token!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(request.token))throw Error('Unauthorized');
 const now=new Date().toISOString();
 const row=await env.DB.prepare("SELECT u.id,t.client_id,t.scope,c.enabled,c.allowed_scopes FROM sso_access_tokens t JOIN users u ON u.id=t.user_id JOIN sso_clients c ON c.client_id=t.client_id WHERE t.token_hash=? AND t.client_id=? AND c.enabled=1 AND t.revoked_at IS NULL AND t.expires_at>? AND u.status='active'").bind(await digest(request.token),env.CITY_OIDC_CLIENT_ID,now).first();
 if(!row||!validSubject(row.id)||!clientGrantAllowed(row,row.scope))throw Error('Unauthorized');
 return {issuer:env.SSO_ISSUER,subject:row.id,clientId:row.client_id,audience,purpose:'city-access-token'};
}
function page(message,button=''){
 return new Response('<!doctype html><html lang="en"><meta name="viewport" content="width=device-width,initial-scale=1"><title>DomisLink Digital ID</title><style>body{font:18px system-ui;background:#edf4f1;color:#18352b;max-width:35rem;margin:auto;padding:1.5rem}main{background:white;border-radius:24px;padding:1.5rem}button,a{display:inline-block;padding:12px;color:#174b3a}button{background:#d5eedf;border:1px solid #174b3a;border-radius:12px;font:inherit}</style><main><h1>DomisLink Digital ID</h1><p>'+message+'</p><p>This is a registered DomisLink platform identity, not a national ID or professional verification. No identity number or contact details are made public. Registration does not verify the truth of a report.</p>'+button+'<p><a href="/account">Back to my account</a></p></main></html>',{headers:{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store','Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",'X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer'}});
}
export async function platformDigitalId(request,env,{sessionHash}={}){
 const path=new URL(request.url).pathname;
 if(!['/digital-id','/digital-id/register','/digital-id/revoke'].includes(path))return null;
 if(!enabled(env)||new URL(request.url).origin!==env.SSO_ISSUER)return json({error:'not_found'},404);
 const hash=await sessionHash?.(request);
 const now=new Date().toISOString();
 const account=hash?await env.DB.prepare(`SELECT u.id,d.status, ${approvedContact} AS contact_verified FROM sso_sessions s JOIN users u ON u.id=s.user_id LEFT JOIN sso_platform_digital_ids d ON d.user_id=u.id WHERE s.token_hash=? AND s.expires_at>? AND u.status='active'`).bind(hash,now).first():null;
 if(!account)return request.method==='GET'?Response.redirect(env.SSO_ISSUER+'/account',302):json({error:'authentication_required'},401);
 if(path==='/digital-id'&&request.method==='GET'){
  if(account.status==='active'&&account.contact_verified)return page('Your registered DomisLink Digital ID is active.','<form method="post" action="/digital-id/revoke"><label><input name="consent" value="yes" type="checkbox" required> I understand that revoking my ID disables reporting.</label><p><button>Revoke my platform ID</button></p></form>');
  if(account.status)return page('Your existing digital ID is not active. Contact DomisLink support for review.');
  if(!account.contact_verified)return page('Verify your email address or mobile phone using your DomisLink account before registration.');
  return page('Register to participate in Community Square.','<form method="post" action="/digital-id/register"><label><input name="consent" value="yes" type="checkbox" required> I agree to register my DomisLink identity for accountable local reporting.</label><p><button>Register my Digital ID</button></p></form>');
 }
 if(request.method!=='POST'||path==='/digital-id'||request.headers.get('Origin')!==env.SSO_ISSUER||!request.headers.get('Content-Type')?.startsWith('application/x-www-form-urlencoded'))return json({error:'forbidden'},403);
 const length=Number(request.headers.get('Content-Length')||0);if(length>1024)return json({error:'too_large'},413);
 const reader=request.body?.getReader();if(!reader)return json({error:'consent_required'},400);let size=0,raw='';const decoder=new TextDecoder();try{for(;;){const {done,value}=await reader.read();if(done)break;size+=value.byteLength;if(size>1024){await reader.cancel();return json({error:'too_large'},413)}raw+=decoder.decode(value,{stream:true})}raw+=decoder.decode()}finally{reader.releaseLock()}if(new URLSearchParams(raw).get('consent')!=='yes')return json({error:'consent_required'},400);
 if(path.endsWith('/register')){
  if(!account.contact_verified)return json({error:'verified_contact_required'},403);
  await env.DB.prepare(`INSERT INTO sso_platform_digital_ids(user_id,id,status,consent_version,registered_at,updated_at) SELECT u.id,?,'active',?,?,? FROM sso_sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>? AND u.status='active' AND ${approvedContact} ON CONFLICT(user_id) DO NOTHING`).bind(crypto.randomUUID(),version,now,now,hash,now).run();
 }else{
  await env.DB.prepare("UPDATE sso_platform_digital_ids SET status='revoked',updated_at=? WHERE user_id IN (SELECT u.id FROM sso_sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>? AND u.status='active') AND status='active'").bind(now,hash,now).run();
 }
 return Response.redirect(env.SSO_ISSUER+'/digital-id',303);
}
