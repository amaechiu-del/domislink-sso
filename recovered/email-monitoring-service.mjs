import {createEmailMonitoringVerifier} from './email-monitoring-auth.mjs';
import {emailMonitoringHttp} from './email-monitoring-http.mjs';
// Trusted server configuration only. No request-supplied key material.
export async function emailMonitoringService(request,env){
 const unavailable=()=>Response.json({error:'unavailable'},{status:503,headers:{'Cache-Control':'no-store'}});
 if(env.CENTRAL_EMAIL_MONITORING_ENABLED!=='true')return unavailable();
 let verify;
 try {
  const raw=env.EMAIL_MONITORING_TRUSTED_JWKS;
  if(typeof raw!=='string'||raw.length>65536)return unavailable();
  const jwks=JSON.parse(raw);
  verify=createEmailMonitoringVerifier({issuer:env.SSO_ISSUER||'https://sso.domislink.com',keys:jwks.keys});
 }catch{return unavailable();}
 return emailMonitoringHttp(request,env,verify);
}
