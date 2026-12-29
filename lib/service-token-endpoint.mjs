import {deriveAttemptBucket} from './service-rate-maintenance.mjs';
import {consumeServiceAttempt} from './service-rate-limit.mjs';
import {auditedServiceToken} from './audited-service-token.mjs';
const reply=(body,status)=>new Response(JSON.stringify(body),{status,headers:{'Content-Type':'application/json','Cache-Control':'no-store','Pragma':'no-cache','X-Content-Type-Options':'nosniff'}});
export async function serviceTokenEndpoint(request,{enabled,db,repository,pepper,ratePepper,signAccessToken,trustedNetwork,now=Date.now()}={}){
 if(enabled!==true)return reply({error:'temporarily_unavailable'},503);
 if(request.method!=='POST')return reply({error:'invalid_request'},405);
 try{
 const networkBucket=await deriveAttemptBucket({kind:'network',identity:trustedNetwork,pepper:ratePepper});
 if(!networkBucket)return reply({error:'temporarily_unavailable'},503);
 if(!(await consumeServiceAttempt({db,bucketKey:networkBucket,now,limit:60})).allowed)return reply({error:'rate_limited'},429);
 if(request.headers.get('content-type')?.split(';')[0].trim().toLowerCase()!=='application/x-www-form-urlencoded'||!request.body)return reply({error:'invalid_request'},400);
 const reader=request.body.getReader();let size=0;const decoder=new TextDecoder('utf-8',{fatal:true});let body='';
 try{while(true){const {done,value}=await reader.read();if(done)break;size+=value.byteLength;if(size>4096){await reader.cancel();return reply({error:'invalid_request'},400);}body+=decoder.decode(value,{stream:true});}body+=decoder.decode();}finally{reader.releaseLock();}
 const form=new URLSearchParams(body),fields=['grant_type','client_id','credential_id','client_secret','audience','scope'];
 if([...form.keys()].length!==fields.length||fields.some(k=>form.getAll(k).length!==1)||form.get('grant_type')!=='client_credentials')return reply({error:'invalid_request'},400);
 const clientId=form.get('client_id'),credentialId=form.get('credential_id'),secret=form.get('client_secret'),audience=form.get('audience'),scopes=form.get('scope').split(' ');
 if(![clientId,credentialId].every(v=>/^[A-Za-z0-9_-]{1,128}$/.test(v))||!/^[a-f0-9]{64}$/.test(secret)||!/^[A-Za-z0-9:_-]{1,128}$/.test(audience)||scopes.length>20||!scopes.every(v=>/^[A-Za-z0-9:_-]{1,128}$/.test(v)))return reply({error:'invalid_request'},400);
 const bucketKey=await deriveAttemptBucket({kind:'client',identity:clientId,pepper:ratePepper});
 if(!(await consumeServiceAttempt({db,bucketKey,now})).allowed)return reply({error:'rate_limited'},429);
 const token=await auditedServiceToken({db,repository,clientId,credentialId,secret,audience,scopes,pepper,signAccessToken,now});
 return token?reply(token,200):reply({error:'invalid_client'},401);
 }catch{return reply({error:'temporarily_unavailable'},503);}
}
