import {requestServiceToken} from './service-token-request.mjs';
import {recordServiceAudit} from './service-audit.mjs';
export async function auditedServiceToken({db,...args}={}){
 try{
 const token=await requestServiceToken(args);
 const recorded=await recordServiceAudit({db,clientId:args.clientId,eventType:token?'token_issued':'token_denied',now:args.now??Date.now()});
 // Never release a token when its audit write is unconfirmed.
 return recorded&&token?token:null;
 }catch{return null;}
}
