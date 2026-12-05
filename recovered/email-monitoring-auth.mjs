// Internal verifier. Keys must originate from trusted gateway configuration, never token headers.
export function createEmailMonitoringVerifier({issuer,keys,clock=()=>Math.floor(Date.now()/1000)}){
 const validIssuer=issuer==='https://sso.domislink.com'||/^https:\/\/domislink-sso-(?:registry|confidential)-staging\.[a-z0-9-]+\.workers\.dev$/.test(issuer);
 if(!validIssuer||!Array.isArray(keys)||!keys.length||keys.length>16)throw Error('monitoring_auth_unconfigured');
 const trusted=new Map();
 for(const key of keys){
  if(key.kty!=='RSA'||typeof key.kid!=='string'||!key.kid||trusted.has(key.kid)||key.d|| (key.alg&&key.alg!=='RS256'))throw Error('invalid_monitoring_key');
  trusted.set(key.kid,structuredClone(key));
 }
 function decode(s){if(!/^[A-Za-z0-9_-]+$/.test(s))throw Error('invalid_token');return Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));}
 function json(s){return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(decode(s)));}
 return async function verify(token,{audience}={}){
  if(audience!=='domislink-email'||typeof token!=='string'||token.length>8192)throw Error('invalid_token');
  const parts=token.split('.');if(parts.length!==3)throw Error('invalid_token');
  const [h,p,s]=parts,header=json(h);
  if(header.alg!=='RS256'||typeof header.kid!=='string'||header.crit!==undefined||header.jku!==undefined||header.jwk!==undefined||header.x5u!==undefined)throw Error('invalid_token');
  const jwk=trusted.get(header.kid);if(!jwk)throw Error('invalid_token');
  const key=await crypto.subtle.importKey('jwk',jwk,{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['verify']);
  if(key.algorithm.modulusLength<2048||!await crypto.subtle.verify('RSASSA-PKCS1-v1_5',key,decode(s),new TextEncoder().encode(h+'.'+p)))throw Error('invalid_token');
  const c=json(p),now=clock();
  if(!Number.isSafeInteger(now)||c.iss!==issuer||c.aud!==audience||c.token_use!=='service'||c.scope!=='email:monitor'||typeof c.client_id!=='string'||!/^[a-z0-9_-]{1,80}$/.test(c.client_id)||c.sub!=='service:'+c.client_id||!Number.isSafeInteger(c.iat)||!Number.isSafeInteger(c.exp)||c.iat>now||c.exp<=now||c.exp<=c.iat||c.exp-c.iat>300||(c.nbf!==undefined&&(!Number.isSafeInteger(c.nbf)||c.nbf>now)))throw Error('invalid_token');
  return Object.freeze({iss:c.iss,aud:c.aud,sub:c.sub,client_id:c.client_id,token_use:c.token_use,scope:c.scope});
 };
}
