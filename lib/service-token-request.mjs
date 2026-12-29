import {issueServiceToken} from './service-token.mjs';
export async function requestServiceToken({repository,clientId,credentialId,secret,audience,scopes,pepper,signAccessToken,now=Date.now()}={}){
 try{
 const records=await repository.loadAuthorization({clientId,credentialId,audience});
 if(!records||records.client.clientId!==clientId||records.record.credentialId!==credentialId)return null;
 return await issueServiceToken({...records,secret,audience,scopes,pepper,signAccessToken,now});
 }catch{return null;}
}
