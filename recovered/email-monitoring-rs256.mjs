// Review-only verifier. Keys must come from trusted server configuration.
export function createMonitoringVerifier({issuer,keys,now=()=>Math.floor(Date.now()/1000)}){
 if(typeof issuer!=='string'||!issuer.startsWith('https://')||!Array.isArray(keys))throw Error('monitoring_config');
 const decode=s=>{if(!/^[A-Za-z0-9_-]+$/.test(s))throw Error('invalid_token');return Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));};
 const json=s=>JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(decode(s)));
 return async(token,{audience}={})=>{
 if(typeof token!=='string'||token.length>8192||audience!=='domislink-email')throw Error('invalid_token');
 const parts=token.split('.');if(parts.length!==3)throw Error('invalid_token');
 const [h,p,s]=parts;const header=json(h);if(header.alg!=='RS256'||typeof header.kid!=='string'||header.crit!==undefined)throw Error('invalid_token');
 const matches=keys.filter(k=>k.kid===header.kid&&k.kty==='RSA'&&(!k.alg||k.alg==='RS256')&&(!k.use||k.use==='sig'));
 if(matches.length!==1)throw Error('invalid_token');
 const key=await crypto.subtle.importKey('jwk',matches[0],{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['verify']);
 if(key.algorithm.modulusLength<2048||!await crypto.subtle.verify('RSASSA-PKCS1-v1_5',key,decode(s),new TextEncoder().encode(h+'.'+p)))throw Error('invalid_token');
 const c=json(p),t=now();if(c.iss!==issuer||c.aud!==audience||c.token_use!=='service'||c.scope!=='email:monitor'||typeof c.client_id!=='string'||!/^[a-z0-9_-]{1,80}$/.test(c.client_id)||c.sub!=='service:'+c.client_id||!Number.isSafeInteger(c.iat)||!Number.isSafeInteger(c.exp)||c.iat>t||c.exp<=t||c.exp-c.iat>300||(c.nbf!==undefined&&(!Number.isSafeInteger(c.nbf)||c.nbf>t)))throw Error('invalid_token');
 return Object.freeze({token_use:c.token_use,scope:c.scope,client_id:c.client_id,sub:c.sub,aud:c.aud});
 };
}
