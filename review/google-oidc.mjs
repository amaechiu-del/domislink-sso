// Review-only Google OIDC adapter. No HTTP route, storage binding or account provisioning is enabled here.
// TX is an internal durable transaction port: create returns true only on a unique persisted state,
// consume must atomically delete exactly the unexpired row for stateHash + browserHash (otherwise null).
// Only bind this to the existing central SSO after the isolated D1 schema and Google callback are reviewed.
const issuer='https://accounts.google.com';
const authorization='https://accounts.google.com/o/oauth2/v2/auth';
const tokenEndpoint='https://oauth2.googleapis.com/token';
const jwksEndpoint='https://www.googleapis.com/oauth2/v3/certs';
const origins=new Set(['https://sso.domislink.com','https://sso-staging.domislink.com']);
const tokenPattern=/^[A-Za-z0-9_-]{43}$/;
const encode=bytes=>btoa(String.fromCharCode(...bytes)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
const random=()=>encode(crypto.getRandomValues(new Uint8Array(32)));
const digest=async value=>encode(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(value))));
const verifiedIdentities=new WeakSet();
const denied=()=>new Error('Google sign-in could not be verified.');
function config(c){
 if(c?.enabled!==true||!origins.has(c.ssoOrigin)||typeof c.clientId!=='string'||!/^[-A-Za-z0-9_]{10,120}\.apps\.googleusercontent\.com$/.test(c.clientId)||typeof c.clientSecret!=='string'||!c.clientSecret||c.clientSecret.length>512||c.redirectUri!==c.ssoOrigin+'/auth/google/callback')throw denied();
 return c;
}
function safeReturn(value){
 if(typeof value!=='string'||value.length>4096||!value.startsWith('/oauth/authorize?')||value.includes('#')||/[\r\n]/.test(value))return '/account';
 const u=new URL(value,'https://sso.domislink.com');
 return u.origin==='https://sso.domislink.com'&&u.pathname==='/oauth/authorize'?value:'/account';
}
export async function beginGoogle(configInput,tx,returnPath='/account',now=Date.now()){
 const c=config(configInput),state=random(),browser=random(),nonce=random(),verifier=random();
 if(!await tx.create({stateHash:await digest(state),browserHash:await digest(browser),nonce,verifier,clientId:c.clientId,redirectUri:c.redirectUri,expiresAt:now+300000,returnPath:safeReturn(returnPath)}))throw denied();
 const url=new URL(authorization);url.search=new URLSearchParams({client_id:c.clientId,redirect_uri:c.redirectUri,response_type:'code',scope:'openid email profile',state,nonce,code_challenge:await digest(verifier),code_challenge_method:'S256'}).toString();
 return {authorizationUrl:url.href,browser,expiresIn:300};
}
function decode(value){if(typeof value!=='string'||!/^[A-Za-z0-9_-]+$/.test(value))throw denied();return Uint8Array.from(atob(value.replaceAll('-','+').replaceAll('_','/')+'='.repeat((4-value.length%4)%4)),x=>x.charCodeAt(0))}
const decodeJson=value=>JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(decode(value)));
async function boundedJson(fetcher,url,init){
 const r=await fetcher(url,{...init,redirect:'error',signal:AbortSignal.timeout(10000)});
 if(!r.ok||Number(r.headers.get('content-length')||0)>65536||!r.body)throw denied();
 const reader=r.body.getReader();let size=0,text='';const decoder=new TextDecoder('utf-8',{fatal:true});
 try{for(;;){const {done,value}=await reader.read();if(done)break;size+=value.byteLength;if(size>65536){void reader.cancel().catch(()=>{});throw denied()}text+=decoder.decode(value,{stream:true})}text+=decoder.decode()}finally{reader.releaseLock()}
 const payload=JSON.parse(text);if(!payload||typeof payload!=='object'||Array.isArray(payload))throw denied();return payload;
}
async function verify(raw,keys,c,nonce,now){
 if(typeof raw!=='string'||raw.length>16384||!Array.isArray(keys)||keys.length>32)throw denied();
 const parts=raw.split('.');if(parts.length!==3)throw denied();const [h,p,s]=parts,header=decodeJson(h),claims=decodeJson(p);
 if(header.alg!=='RS256'||typeof header.kid!=='string'||header.crit!==undefined)throw denied();
 const candidates=keys.filter(k=>k?.kid===header.kid&&k.kty==='RSA'&&(!k.alg||k.alg==='RS256')&&(!k.use||k.use==='sig')&&!['d','p','q','dp','dq','qi','oth'].some(field=>field in k));
 if(candidates.length!==1)throw denied();
 const key=await crypto.subtle.importKey('jwk',candidates[0],{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['verify']);
 if(key.algorithm.modulusLength<2048||!await crypto.subtle.verify('RSASSA-PKCS1-v1_5',key,decode(s),new TextEncoder().encode(h+'.'+p)))throw denied();
 const seconds=Math.floor(now/1000);
 if(claims.iss!==issuer||claims.aud!==c.clientId||(claims.azp!==undefined&&claims.azp!==c.clientId)||claims.nonce!==nonce||!Number.isSafeInteger(claims.iat)||claims.iat<seconds-600||claims.iat>seconds+30||!Number.isSafeInteger(claims.exp)||claims.exp<=seconds||claims.exp<=claims.iat||(claims.nbf!==undefined&&(!Number.isSafeInteger(claims.nbf)||claims.nbf>seconds))||typeof claims.sub!=='string'||!/^[A-Za-z0-9_-]{1,255}$/.test(claims.sub)||claims.email_verified!==true||typeof claims.email!=='string'||claims.email.length>254||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(claims.email))throw denied();
 const identity=Object.freeze({issuer,subject:claims.sub,email:claims.email.toLowerCase()});verifiedIdentities.add(identity);return identity;
}
export async function finishGoogle(configInput,tx,{callbackUrl,browser},fetcher,now=Date.now()){
 try{
  const c=config(configInput),url=new URL(callbackUrl),p=url.searchParams;
  if(url.origin+url.pathname!==c.redirectUri||url.username||url.password||url.hash||p.has('error')||p.getAll('state').length!==1||p.getAll('code').length!==1||!tokenPattern.test(p.get('state')||'')||!tokenPattern.test(browser||'')||!p.get('code')||p.get('code').length>4096)throw denied();
  const saved=await tx.consume(await digest(p.get('state')),await digest(browser),now);
  if(!saved||saved.expiresAt<=now||saved.clientId!==c.clientId||saved.redirectUri!==c.redirectUri||!tokenPattern.test(saved.nonce)||!tokenPattern.test(saved.verifier))throw denied();
  const tokens=await boundedJson(fetcher,tokenEndpoint,{method:'POST',body:new URLSearchParams({grant_type:'authorization_code',client_id:c.clientId,client_secret:c.clientSecret,redirect_uri:c.redirectUri,code:p.get('code'),code_verifier:saved.verifier})});
  const keys=await boundedJson(fetcher,jwksEndpoint,{method:'GET'});
  const identity=await verify(tokens.id_token,keys.keys,c,saved.nonce,now);
  return {identity,returnPath:safeReturn(saved.returnPath)};
 }catch{throw denied()}
}
// Immutable identity lookup only. An existing email match never grants a user or workspace.
// The caller must use an atomic explicit authenticated linking/provisioning workflow separately.
export async function resolveGoogleSubject(repository,identity){
 if(!verifiedIdentities.has(identity)||identity?.issuer!==issuer||typeof identity.subject!=='string'||!/^[A-Za-z0-9_-]{1,255}$/.test(identity.subject)||typeof identity.email!=='string')throw denied();
 const mapped=await repository.lookup(identity.issuer,identity.subject);
 if(mapped)return mapped.status==='active'&&mapped.userStatus==='active'?{kind:'mapped',userId:mapped.userId}:{kind:'blocked'};
 return await repository.emailExists(identity.email)?{kind:'explicit-link-required'}:{kind:'provisioning-required'};
}
