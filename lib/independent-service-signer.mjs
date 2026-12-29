const enc=new TextEncoder();
const b64url=bytes=>btoa(String.fromCharCode(...bytes)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
export async function independentServiceSigner(env){
 const pem=env.SERVICE_PRIVATE_KEY_PEM,kid=env.SERVICE_KEY_ID;
 if(typeof pem!=='string'||pem.length>12000||!/^service-[A-Za-z0-9_-]{1,64}$/.test(kid??'')||kid===env.OIDC_KEY_ID||pem===env.OIDC_PRIVATE_KEY_PEM)throw Error('invalid service signing configuration');
 const match=pem.trim().match(/^-----BEGIN PRIVATE KEY-----\s+([A-Za-z0-9+/=\s]+)-----END PRIVATE KEY-----$/);
 if(!match)throw Error('invalid service key');
 const key=await crypto.subtle.importKey('pkcs8',Uint8Array.from(atob(match[1].replace(/\s/g,'')),c=>c.charCodeAt(0)),{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['sign']);
 if(key.algorithm.modulusLength<2048)throw Error('weak service key');
 return async claims=>{
 if(claims?.token_use!=='service_access'||claims.iss!=='https://sso.domislink.com'||!Number.isSafeInteger(claims.iat)||!Number.isSafeInteger(claims.exp)||claims.exp<=claims.iat||claims.exp-claims.iat>300)throw Error('invalid service claims');
 const data=b64url(enc.encode(JSON.stringify({alg:'RS256',typ:'at+jwt',kid})))+'.'+b64url(enc.encode(JSON.stringify(claims)));
 return data+'.'+b64url(new Uint8Array(await crypto.subtle.sign('RSASSA-PKCS1-v1_5',key,enc.encode(data))));
 };
}
