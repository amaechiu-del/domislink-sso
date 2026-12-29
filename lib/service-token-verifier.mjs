const decode=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
const json=s=>JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(decode(s)));
export async function verifyServiceToken(token,{jwks,audience,now=Date.now()}={}){
 try{
 if(typeof token!=='string'||token.length>8192||typeof audience!=='string'||!audience||!Number.isSafeInteger(now))return null;
 const parts=token.split('.');
 if(parts.length!==3||!parts.every(p=>/^[A-Za-z0-9_-]+$/.test(p)))return null;
 const [h,p,s]=parts,header=json(h);
 if(header.alg!=='RS256'||typeof header.kid!=='string'||header.crit!==undefined||header.jku!==undefined||header.jwk!==undefined||header.x5u!==undefined)return null;
 if(!Array.isArray(jwks?.keys)||jwks.keys.length>20)return null;
 const matches=jwks.keys.filter(k=>k.kid===header.kid&&k.kty==='RSA'&&k.alg==='RS256'&&k.use==='sig');
 if(matches.length!==1)return null;
 const key=await crypto.subtle.importKey('jwk',matches[0],{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['verify']);
 if(key.algorithm.modulusLength<2048||!await crypto.subtle.verify('RSASSA-PKCS1-v1_5',key,decode(s),new TextEncoder().encode(h+'.'+p)))return null;
 const c=json(p),t=Math.floor(now/1000);
 if(c.iss!=='https://sso.domislink.com'||c.aud!==audience||c.token_use!=='service_access'||!Number.isSafeInteger(c.iat)||!Number.isSafeInteger(c.exp)||c.iat>t||c.exp<=t||c.exp<=c.iat||c.exp-c.iat>300||(c.nbf!==undefined&&(!Number.isSafeInteger(c.nbf)||c.nbf>t)))return null;
 if(![c.sub,c.client_id,c.jti,c.scope].every(v=>typeof v==='string'&&v.length>0&&v.length<=2048))return null;
 return c;
 }catch{return null;}
}
