import {boundedJson} from './bounded-json.mjs';
// Staging-only access-token adapter. No discovery or untrusted token URLs.
const decode=s=>{if(!/^[A-Za-z0-9_-]+$/.test(s))throw Error('encoding');return Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0))};
const json=s=>JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(decode(s)));
async function verifyToken(token,config,fetcher,now,nonce){
 const isId=nonce!==undefined;
 const {issuer,audience,jwksUrl,tenantClaim}=config;
 if(!issuer||!audience||!jwksUrl||(!isId&&!tenantClaim)||new URL(issuer).protocol!=='https:'||new URL(jwksUrl).origin!==new URL(issuer).origin)throw Error('configuration');
 if(typeof token!=='string'||token.length>16384)throw Error('token');
 const parts=token.split('.');if(parts.length!==3)throw Error('token');
 const [h,p,s]=parts,header=json(h),claims=json(p);
 if(header.alg!=='RS256'||(isId?header.typ!==undefined&&header.typ!=='JWT':header.typ!=='at+jwt')||typeof header.kid!=='string'||header.crit!==undefined)throw Error('header');
 if(claims.iss!==issuer||!(claims.aud===audience||Array.isArray(claims.aud)&&claims.aud.includes(audience))||!Number.isSafeInteger(claims.exp)||claims.exp<=now||!Number.isSafeInteger(claims.iat)||claims.iat>now+30||claims.exp<=claims.iat|| (claims.nbf!==undefined&&(!Number.isSafeInteger(claims.nbf)||claims.nbf>now)))throw Error('claims');
 if(typeof claims.sub!=='string'||!claims.sub)throw Error('identity');
 if(isId){if(typeof nonce!=='string'||!nonce||claims.nonce!==nonce||(Array.isArray(claims.aud)&&claims.aud.length>1&&claims.azp!==audience)||(claims.azp!==undefined&&claims.azp!==audience))throw Error('nonce or authorized party');}else if(typeof claims[tenantClaim]!=='string'||!claims[tenantClaim])throw Error('identity');
 const response=await fetcher(jwksUrl,{redirect:'error',signal:AbortSignal.timeout(5000)});if(!response.ok)throw Error('jwks');
 if(response.redirected||(response.url&&response.url!==jwksUrl))throw Error('jwks');
 const {keys}=await boundedJson(response,131072);if(!Array.isArray(keys))throw Error('keys');
 const matches=keys.filter(k=>k.kid===header.kid&&k.kty==='RSA'&&(!k.alg||k.alg==='RS256')&&(!k.use||k.use==='sig'));
 if(matches.length!==1)throw Error('key');
 const key=await crypto.subtle.importKey('jwk',matches[0],{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['verify']);
 if(key.algorithm.modulusLength<2048||!await crypto.subtle.verify('RSASSA-PKCS1-v1_5',key,decode(s),new TextEncoder().encode(h+'.'+p)))throw Error('signature');
 return isId?{subject:claims.sub,expiresAt:claims.exp}:{tenant:claims[tenantClaim],subject:claims.sub};
}
export async function verifyAccessToken(token,config,fetcher=fetch,now=Math.floor(Date.now()/1000)){return verifyToken(token,config,fetcher,now,undefined)}
export async function verifyIdToken(token,config,nonce,fetcher=fetch,now=Math.floor(Date.now()/1000)){if(typeof nonce!=='string'||!nonce)throw Error('nonce');return verifyToken(token,config,fetcher,now,nonce)}
export default {async fetch(request,env){try{if(request.method!=='POST'||new URL(request.url).pathname!=='/verify')return new Response(null,{status:404});const auth=request.headers.get('Authorization');if(!auth?.startsWith('Bearer '))throw Error('auth');const identity=await verifyAccessToken(auth.slice(7),{issuer:env.OIDC_ISSUER,audience:env.OIDC_AUDIENCE,jwksUrl:env.OIDC_JWKS_URL,tenantClaim:env.OIDC_TENANT_CLAIM});return Response.json(identity,{headers:{'Cache-Control':'no-store'}})}catch{return new Response(null,{status:401})}}};
