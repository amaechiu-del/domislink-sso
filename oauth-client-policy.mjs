// Current-registration checks shared by public OAuth user grants and private City identity RPC.
// These rules apply to opaque user tokens only; machine client_credentials grants remain separate.
const SUPPORTED=new Set(['openid','profile','email','phone']);
function scopeSet(value){
 if(typeof value!=='string'||!value.trim()||value.length>512)return null;
 const parts=value.trim().split(/\s+/);
 if(parts.some(x=>!/^[A-Za-z0-9:._~-]+$/.test(x))||new Set(parts).size!==parts.length)return null;
 return new Set(parts);
}
export function clientGrantAllowed(client,scope,redirectUri){
 const granted=scopeSet(scope),allowed=scopeSet(client?.allowed_scopes);
 if(client?.enabled!==1||!granted?.has('openid')||!allowed||[...granted].some(x=>!SUPPORTED.has(x)||!allowed.has(x)))return false;
 if(redirectUri!==undefined){
  if(typeof redirectUri!=='string'||!redirectUri||redirectUri.length>2048)return false;
  let redirects;try{redirects=JSON.parse(client.redirect_uris)}catch{return false}
  if(!Array.isArray(redirects)||redirects.length<1||redirects.length>20||!redirects.every(x=>typeof x==='string'&&x.length>0&&x.length<=2048)||!redirects.includes(redirectUri))return false;
 }
 return true;
}
export async function storeUserTokenPair(env,client,userId,scope,accessHash,accessExpiry,refreshHash,refreshExpiry){
 // Match the reviewed current client snapshot and active user at the moment of insertion.
 // Both statements share one D1 atomic batch; a disabled/narrowed client never receives new tokens.
 if(!clientGrantAllowed(client,scope))return false;
 const condition=" WHERE EXISTS(SELECT 1 FROM sso_clients c WHERE c.client_id=? AND c.enabled=1 AND c.allowed_scopes=? AND c.redirect_uris=?) AND EXISTS(SELECT 1 FROM users u WHERE u.id=? AND u.status='active')";
 const row=(table,hash,expiry)=>env.DB.prepare("INSERT INTO "+table+"(token_hash,client_id,user_id,scope,expires_at) SELECT ?,?,?,?,?"+condition).bind(hash,client.client_id,userId,scope,expiry,client.client_id,client.allowed_scopes,client.redirect_uris,userId);
 const results=await env.DB.batch([row('sso_access_tokens',accessHash,accessExpiry),row('sso_refresh_tokens',refreshHash,refreshExpiry)]);
 return results.length===2&&results.every(r=>Number(r.meta?.changes)===1);
}
