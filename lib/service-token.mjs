import {authorizeServiceScopes} from './service-permissions.mjs';
import {verifyServiceCredential} from './service-credentials.mjs';
export async function issueServiceToken({client,record,secret,pepper,grants,audience,scopes,signAccessToken,now=Date.now()}={}){
 if(typeof signAccessToken!=='function'||typeof client?.subject!=='string'||!/^[A-Za-z0-9:_-]{1,128}$/.test(client.subject))return null;
 if(!await verifyServiceCredential({client,record,secret,pepper,now}))return null;
 const permission=authorizeServiceScopes({client,grants,audience,scopes});
 if(!permission)return null;
 const iat=Math.floor(now/1000),exp=Math.min(iat+300,Math.floor(record.expiresAt/1000));
 if(exp<=iat)return null;
 const claims={iss:'https://sso.domislink.com',sub:client.subject,client_id:client.clientId,aud:permission.audience,scope:permission.scopes.join(' '),iat,exp,jti:crypto.randomUUID(),token_use:'service_access'};
 try{
 const token=await signAccessToken(claims);
 if(typeof token!=='string'||!token)return null;
 return {access_token:token,token_type:'Bearer',expires_in:exp-iat,scope:claims.scope};
 }catch{return null;}
}
