import {emailMonitoringHttp} from './email-monitoring-http.mjs';
import {createMonitoringVerifier} from './email-monitoring-rs256.mjs';
// Review-only entry point; configuration must be supplied by the Worker, never the request.
export async function authenticatedEmailMonitoring(request,env){
 if(env.CENTRAL_EMAIL_MONITORING_ENABLED!=='true')return Response.json({error:'unavailable'},{status:503,headers:{'Cache-Control':'no-store'}});
 let verify;
 try{
 const keys=JSON.parse(env.EMAIL_MONITORING_PUBLIC_JWKS).keys;
 if(!Array.isArray(keys)||keys.length<1||keys.length>16||keys.some(k=>!k||k.d!==undefined||k.kty!=='RSA'||typeof k.kid!=='string'))throw Error('monitoring_config');
 verify=createMonitoringVerifier({issuer:'https://sso.domislink.com',keys});
 }catch{return Response.json({error:'unavailable'},{status:503,headers:{'Cache-Control':'no-store'}});}
 return emailMonitoringHttp(request,env,verify);
}
