// Staging-only consumer contract derived from recovered Central SSO /oauth/userinfo.
// Candidate identities are proposals, not evidence of registration or live acceptance.
// No token, subject, or provider error is logged. Never use an ID token as a bearer.
export const STAGING_ISSUER="https://sso-staging.domislink.com";
export const STAGING_IDENTITY_MODE="staging-opaque-userinfo-v1";
const candidates=Object.freeze({
 "high-school":Object.freeze({clientId:"domislink-high-school-staging",origin:"https://highschool-staging.domislink.com",redirectUri:"https://highschool-staging.domislink.com/api/auth/sso/callback"}),
 "aviation-academy":Object.freeze({clientId:"domislink-aviation-academy-staging",origin:"https://academy-staging.domislink.com",redirectUri:"https://academy-staging.domislink.com/auth/callback"})
});
export function stagingAcademyCandidate(application){
 if(!Object.hasOwn(candidates,application))throw Error("Unknown staging application");
 return candidates[application];
}
export class StagingIdentityError extends Error{
 constructor(status){super(status===401?"identity denied":"identity unavailable");this.status=status;}
}
const reject=status=>{throw new StagingIdentityError(status);};
export function assertStagingIdentityConfig({application,issuer,clientId,origin,mode,enabled}={}){
 const candidate=stagingAcademyCandidate(application);
 if(issuer!==STAGING_ISSUER||clientId!==candidate.clientId||origin!==candidate.origin||mode!==STAGING_IDENTITY_MODE||enabled!=="true")reject(503);
 return candidate;
}
export function isOpaqueAccessToken(token){
 return typeof token==="string"&&/^[A-Za-z0-9_-]{43}$/.test(token);
}
async function boundedJson(response){
 const type=response.headers.get("content-type")?.split(";")[0].trim().toLowerCase();
 const length=response.headers.get("content-length");
 if(type!=="application/json"||(length!==null&&(!/^\d+$/.test(length)||Number(length)>8192))||!response.body)throw Error("invalid response");
 const reader=response.body.getReader(),chunks=[];let size=0;
 try{
  while(true){const {done,value}=await reader.read();if(done)break;size+=value.byteLength;if(size>8192){await reader.cancel().catch(()=>{});throw Error("size");}chunks.push(value);}
 }finally{reader.releaseLock();}
 const bytes=new Uint8Array(size);let offset=0;
 for(const chunk of chunks){bytes.set(chunk,offset);offset+=chunk.byteLength;}
 return JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(bytes));
}
const subjectValid=s=>typeof s==="string"&&s.length>0&&s.length<=256&&s.trim()===s&&!/[\u0000-\u001f\u007f]/.test(s);
export function createStagingUserinfoVerifier({fetcher=globalThis.fetch,...config}={}){
 const candidate=assertStagingIdentityConfig(config);
 if(typeof fetcher!=="function")reject(503);
 const url=STAGING_ISSUER+"/oauth/userinfo";
 return async token=>{
  if(!isOpaqueAccessToken(token))reject(401);
  let response;
  try{
   response=await fetcher(url,{method:"GET",redirect:"error",credentials:"omit",signal:AbortSignal.timeout(5000),
    headers:{Authorization:"Bearer "+token,Accept:"application/json","Cache-Control":"no-store"}});
  }catch{reject(503);}
  if(response.redirected||(response.url&&response.url!==url))reject(503);
  if(response.status===401||response.status===403)reject(401);
  if(!response.ok)reject(503);
  let data;try{data=await boundedJson(response);}catch{reject(503);}
  if(!data||typeof data!=="object"||Array.isArray(data)||data.aud!==candidate.clientId||!subjectValid(data.sub))reject(401);
  // Exact client audience is returned by the recovered server-side opaque-token lookup.
  // The application must separately authorize membership; ignore roles, tenant and email.
  return Object.freeze({issuer:STAGING_ISSUER,clientId:candidate.clientId,subject:data.sub});
 };
}
