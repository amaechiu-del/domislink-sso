import {clientEmailHealth} from './email-client-monitoring.mjs';
import {reviewEmailDelivery} from './email-reconciliation.mjs';
// verifyToken must perform signature, issuer, audience, expiry and service identity verification.
export async function emailMonitoringHttp(request,env,verifyToken){
 const reply=(status,data)=>Response.json(data,{status,headers:{'Cache-Control':'no-store'}});
 if(env.CENTRAL_EMAIL_MONITORING_ENABLED!=='true'||!env.DB||typeof verifyToken!=='function')return reply(503,{error:'unavailable'});
 if(request.method!=='GET')return new Response(null,{status:405,headers:{Allow:'GET','Cache-Control':'no-store'}});
 const url=new URL(request.url);
 if(!['/v1/email/health','/v1/email/delivery'].includes(url.pathname))return reply(404,{error:'not_found'});
 const auth=request.headers.get('Authorization')||'';
 if(!/^Bearer [A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(auth)||auth.length>8192)return reply(401,{error:'unauthorized'});
 let identity;
 try{identity=await verifyToken(auth.slice(7),{audience:'domislink-email'});}catch{return reply(401,{error:'unauthorized'});}
 if(!identity)return reply(401,{error:'unauthorized'});
 try{
 const key=url.pathname.endsWith('/health')?'day':'event_id';
 if(url.searchParams.getAll(key).length!==1||[...url.searchParams.keys()].some(k=>k!==key))return reply(400,{error:'invalid_query'});
 const data=key==='day'?await clientEmailHealth(env.DB,identity,url.searchParams.get(key)):await reviewEmailDelivery(env.DB,identity,url.searchParams.get(key));
 return data===null?reply(404,{error:'not_found'}):reply(200,data);
 }catch(e){if(e.message==='email_forbidden')return reply(403,{error:'forbidden'});if(['invalid_day','email_invalid_event'].includes(e.message))return reply(400,{error:'invalid_query'});return reply(503,{error:'unavailable'});}
}
