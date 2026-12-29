import {serviceTokenEndpoint} from './service-token-endpoint.mjs';
import {serviceRepository} from './d1-service-repository.mjs';
export async function routeServiceGateway(request,env,{trustedNetwork,signAccessToken}={}){
 const url=new URL(request.url);
 if(url.pathname!=='/oauth/service-token')return null;
 const enabled=env.SERVICE_AUTH_ENABLED==='true'&&url.origin==='https://sso.domislink.com'&&!!env.SERVICE_DB&&typeof signAccessToken==='function'&&typeof trustedNetwork==='string'&&/^[a-f0-9]{64}$/.test(env.SERVICE_CREDENTIAL_PEPPER??'')&&/^[a-f0-9]{64}$/.test(env.SERVICE_RATE_PEPPER??'')&&env.SERVICE_RATE_PEPPER!==env.SERVICE_CREDENTIAL_PEPPER;
 return serviceTokenEndpoint(request,{enabled,db:env.SERVICE_DB,repository:enabled?serviceRepository(env.SERVICE_DB):null,pepper:env.SERVICE_CREDENTIAL_PEPPER,ratePepper:env.SERVICE_RATE_PEPPER,trustedNetwork,signAccessToken});
}
