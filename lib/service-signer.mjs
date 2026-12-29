// Pass the existing gateway idToken function, never export private key material.
export function serviceSigner(env,existingSigner){
 return async claims=>{
 if(typeof existingSigner!=='function'||env?.SSO_ISSUER!=='https://sso.domislink.com'||claims?.iss!==env.SSO_ISSUER||claims.token_use!=='service_access'||typeof claims.sub!=='string'||typeof claims.client_id!=='string'||typeof claims.aud!=='string'||typeof claims.scope!=='string'||!Number.isSafeInteger(claims.iat)||!Number.isSafeInteger(claims.exp)||claims.exp<=claims.iat||claims.exp-claims.iat>300||typeof claims.jti!=='string')throw Error('invalid service claims');
 const {iss,sub,client_id,aud,scope,iat,exp,jti,token_use}=claims;
 return existingSigner(env,{iss,sub,client_id,aud,scope,iat,exp,jti,token_use});
 };
}
