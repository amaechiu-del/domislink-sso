// Local candidate only. Authentication callback must independently verify request identity.
const hash=async t=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(t))),x=>x.toString(16).padStart(2,'0')).join('');
const token=()=>Array.from(crypto.getRandomValues(new Uint8Array(32)),x=>x.toString(16).padStart(2,'0')).join('');
export function isolatedOAuth(env,authenticate){
 if(env.DEPLOYMENT_ENV!=='local-family-experiment'||!env.DB||typeof authenticate!=='function')throw Error('Local experiment only');
 const db=env.DB;
 return async request=>{
 const reply=(body,status=200)=>Response.json(body,{status,headers:{'cache-control':'no-store'}});
 if(request.method!=='POST')return reply({error:'invalid_request'},405);
 const path=new URL(request.url).pathname;
 if(!['/oauth/token','/oauth/revoke','/oauth/introspect'].includes(path))return reply({error:'not_found'},404);
 if(!/^application\/x-www-form-urlencoded(?:;|$)/i.test(request.headers.get('content-type')||''))return reply({error:'invalid_request'},400);
 let f;try{f=await request.clone().formData()}catch{return reply({error:'invalid_request'},400)}
 const allowed=path==='/oauth/token'?['grant_type','code','code_verifier','redirect_uri','refresh_token','scope','resource']:['token'];
 for(const [k,v] of f)if(!allowed.includes(k)||f.getAll(k).length!==1||typeof v!=='string'||!v||v.length>2048)return reply({error:'invalid_request'},400);
 if(path==='/oauth/token'&&((f.has('scope')&&f.get('scope')!=='services:read')||(f.has('resource')&&f.get('resource')!=='urn:domislink:registry:local')))return reply({error:'invalid_scope'},400);
 const identity=await authenticate(request.clone());
 if(!identity?.clientId||!identity?.subject)return reply({error:'invalid_client'},401);
 const {clientId,subject}=identity;

 const now=new Date().toISOString(),expiry=new Date(Date.now()+300000).toISOString();
 if(path==='/oauth/token'&&f.get('grant_type')==='authorization_code'){
 // The authenticator must atomically consume the code and validate PKCE before returning this grant.
 if(!identity.grant&&identity.codeConsumed!==true)return reply({error:'invalid_grant'},400);
 const id=crypto.randomUUID(),refresh=token(),access=token();
 const grant=identity.grant;
 const statements=grant?[db.prepare('DELETE FROM experimental_codes WHERE code_hash=? AND client_id=? AND subject=? AND challenge=? AND redirect_uri=? AND expires_at>?').bind(grant.codeHash,clientId,subject,grant.challenge,grant.redirect,now),db.prepare('INSERT INTO experimental_token_families(id,client_id,subject) SELECT ?,?,? WHERE changes()=1').bind(id,clientId,subject)]:[db.prepare('INSERT INTO experimental_token_families(id,client_id,subject) VALUES(?,?,?)').bind(id,clientId,subject)];
 const issued=await db.batch([...statements,db.prepare('INSERT INTO experimental_family_tokens(token_hash,family_id,generation,expires_at) SELECT ?,?,0,? WHERE changes()=1').bind(await hash(refresh),id,new Date(Date.now()+86400000).toISOString()),db.prepare('INSERT INTO experimental_access_tokens(token_hash,family_id,expires_at) SELECT ?,?,? WHERE changes()=1').bind(await hash(access),id,expiry)]);
 if(issued.at(-1).meta.changes!==1)return reply({error:'invalid_grant'},400);
 return reply({access_token:access,refresh_token:refresh,token_type:'Bearer',expires_in:300,scope:'services:read',audience:'urn:domislink:registry:local'});
 }
 const raw=f.get(path==='/oauth/token'?'refresh_token':'token');
 if(typeof raw!=='string'||!raw)return reply({error:'invalid_request'},400);
 const h=await hash(raw);
 if(path==='/oauth/introspect'){
 const row=await db.prepare('SELECT a.token_hash FROM experimental_access_tokens a JOIN experimental_token_families f ON f.id=a.family_id WHERE a.token_hash=? AND f.client_id=? AND f.subject=? AND f.revoked_at IS NULL AND a.expires_at>? AND EXISTS(SELECT 1 FROM experimental_family_tokens t WHERE t.family_id=f.id AND t.revoked_at IS NULL AND t.expires_at>?)').bind(h,clientId,subject,now,now).first();
 return reply(row?{active:true,scope:'services:read',aud:'urn:domislink:registry:local'}:{active:false});
 }
 if(path==='/oauth/revoke'){
 await db.prepare('UPDATE experimental_token_families SET revoked_at=COALESCE(revoked_at,?) WHERE client_id=? AND subject=? AND id IN (SELECT family_id FROM experimental_family_tokens WHERE token_hash=? UNION SELECT family_id FROM experimental_access_tokens WHERE token_hash=?)').bind(now,clientId,subject,h,h).run();return reply({});
 }
 if(f.get('grant_type')!=='refresh_token')return reply({error:'unsupported_grant_type'},400);
 const row=await db.prepare('SELECT t.family_id,t.generation FROM experimental_family_tokens t JOIN experimental_token_families f ON f.id=t.family_id WHERE t.token_hash=? AND f.client_id=? AND f.subject=?').bind(h,clientId,subject).first();
 if(!row)return reply({error:'invalid_grant'},400);
 const refresh=token(),access=token(),next=await hash(refresh);
 const result=await db.batch([
 db.prepare('UPDATE experimental_token_families SET revoked_at=? WHERE id=? AND client_id=? AND subject=? AND revoked_at IS NULL AND EXISTS(SELECT 1 FROM experimental_family_tokens WHERE token_hash=? AND revoked_at IS NOT NULL)').bind(now,row.family_id,clientId,subject,h),
 db.prepare('UPDATE experimental_token_families SET generation=generation+1 WHERE id=? AND client_id=? AND subject=? AND generation=? AND revoked_at IS NULL AND EXISTS(SELECT 1 FROM experimental_family_tokens WHERE token_hash=? AND revoked_at IS NULL AND expires_at>?)').bind(row.family_id,clientId,subject,row.generation,h,now),
 db.prepare('UPDATE experimental_family_tokens SET revoked_at=? WHERE token_hash=? AND changes()=1').bind(now,h),
 db.prepare('INSERT INTO experimental_family_tokens(token_hash,family_id,generation,expires_at) SELECT ?,?,?,? WHERE changes()=1').bind(next,row.family_id,row.generation+1,new Date(Date.now()+86400000).toISOString()),
 db.prepare('INSERT INTO experimental_access_tokens(token_hash,family_id,expires_at) SELECT ?,?,? WHERE changes()=1').bind(await hash(access),row.family_id,expiry)]);
 if(result[4].meta.changes!==1)return reply({error:'invalid_grant'},400);
 return reply({access_token:access,refresh_token:refresh,token_type:'Bearer',expires_in:300,scope:'services:read',audience:'urn:domislink:registry:local'});
 };
}
