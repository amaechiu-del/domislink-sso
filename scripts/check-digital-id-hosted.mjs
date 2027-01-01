import {pathToFileURL} from 'node:url';

const ISSUERS=new Set(['https://sso.domislink.com','https://sso-staging.domislink.com']);
const MAX_BYTES=256*1024;
async function boundedBody(response){
 const reader=response.body?.getReader();
 if(!reader)return '';
 const decoder=new TextDecoder();let size=0,text='';
 try{
  while(true){
   const {done,value}=await reader.read();if(done)break;
   size+=value.byteLength;if(size>MAX_BYTES){void reader.cancel().catch(()=>{});throw Error('response_too_large')}
   text+=decoder.decode(value,{stream:true});
  }
  return text+decoder.decode();
 }finally{reader.releaseLock()}
}
export async function checkDigitalIdHosted(issuer,{request=fetch,timeout=8000}={}){
 if(!ISSUERS.has(issuer))throw Error('Use an exact approved DomisLink SSO issuer');
 const checks=[];
 const check=async (name,path,predicate)=>{
  try{
   const response=await request(issuer+path,{method:'GET',redirect:'manual',cache:'no-store',credentials:'omit',headers:{Accept:'application/json, text/html'},signal:AbortSignal.timeout(timeout)});
   const body=await boundedBody(response);
   const ok=Boolean(predicate(response,body));
   checks.push({name,status:response.status,pass:ok});
  }catch{checks.push({name,status:null,pass:false})}
 };
 const isJson=r=>(r.headers.get('content-type')||'').toLowerCase().startsWith('application/json');
 const json=(r,b)=>r.status===200&&isJson(r)?JSON.parse(b):null;
 await check('issuer-health','/health',(r,b)=>{const j=json(r,b);return j?.ok===true&&j.service==='domislink-universal-sso'&&j.issuer===issuer});
 await check('oidc-discovery','/.well-known/openid-configuration',(r,b)=>{
  const j=json(r,b);
  return j?.issuer===issuer&&j.authorization_endpoint===issuer+'/oauth/authorize'&&j.token_endpoint===issuer+'/oauth/token'&&j.userinfo_endpoint===issuer+'/oauth/userinfo'&&j.jwks_uri===issuer+'/oauth/jwks'&&j.revocation_endpoint===issuer+'/oauth/revoke'&&j.code_challenge_methods_supported?.includes('S256')&&j.id_token_signing_alg_values_supported?.includes('RS256');
 });
 await check('public-jwks','/oauth/jwks',(r,b)=>{
  const j=json(r,b);return Array.isArray(j?.keys)&&j.keys.length>0&&j.keys.every(k=>k.kty==='RSA'&&typeof k.kid==='string'&&!!k.kid&&typeof k.n==='string'&&!!k.n&&typeof k.e==='string'&&!!k.e&&!['d','p','q','dp','dq','qi','oth','k'].some(field=>field in k));
 });
 await check('account-link','/account',(r,b)=>r.status===200&&(r.headers.get('content-type')||'').toLowerCase().startsWith('text/html')&&/<a\b[^>]*\bhref=["']\/digital-id["'][^>]*>/i.test(b));
 await check('anonymous-id-redirect','/digital-id',(r)=>r.status===302&&r.headers.get('location')===issuer+'/account'&&/\bno-store\b/i.test(r.headers.get('cache-control')||''));
 const pass=checks.every(c=>c.pass);
 return {issuer,checks,public_readiness:pass?'passed':'not_verified',authenticated_acceptance:'not_tested',database_binding:'not_verified',private_city_rpc:'not_tested',deployment_authorized:false};
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 try{
  const report=await checkDigitalIdHosted(process.argv[2]);console.log(JSON.stringify(report));
  if(report.public_readiness!=='passed')process.exitCode=1;
 }catch{console.error('Supply the exact approved SSO issuer; no external requests made.');process.exitCode=1}
}
