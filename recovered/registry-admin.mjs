// Gateway-only service. Actor must originate from the gateway's verified session lookup.
export function registryRole(subject, raw) {
 try {const grants=JSON.parse(raw);if(!grants||Array.isArray(grants)||typeof grants!=='object'||typeof subject!=='string'||!subject||!Object.hasOwn(grants,subject))return null;return ['reader','admin'].includes(grants[subject])?grants[subject]:null;} catch{return null;}
}
export async function registerRegistryClient(env,actor) {
 if(env.DEPLOYMENT_ENV!=='staging'||!actor?.id||registryRole(actor.id,env.REGISTRY_ACCESS_GRANTS)!=='admin')throw new Error('Forbidden');
 const client=env.REGISTRY_OIDC_CLIENT_ID, redirect=env.REGISTRY_OIDC_REDIRECT_URI;
 const u=new URL(redirect);
 if(!/^dl_[A-Za-z0-9_-]+$/.test(client)||!/^domislink-onelink-staging\.[a-z0-9-]+\.workers\.dev$/.test(u.hostname)||u.protocol!=='https:'||u.pathname!=='/api/auth/callback'||redirect!==u.origin+u.pathname||u.port)throw new Error('Invalid staging contract');
 const redirects=JSON.stringify([redirect]),scopes='openid profile email';
 // D1 batch is transactional; audit only when the immediately preceding INSERT changed a row.
 await env.DB.batch([
 env.DB.prepare('INSERT INTO sso_clients(client_id,client_name,redirect_uris,allowed_scopes,enabled,created_at) VALUES(?,?,?,?,1,CURRENT_TIMESTAMP) ON CONFLICT(client_id) DO NOTHING').bind(client,'DomisLink Registry staging',redirects,scopes),
 env.DB.prepare("INSERT INTO sso_registry_registration_audit(client_id,actor_subject,action,created_at) SELECT ?,?,'register',CURRENT_TIMESTAMP WHERE changes()=1").bind(client,actor.id)
 ]);
 const row=await env.DB.prepare('SELECT redirect_uris,allowed_scopes,enabled FROM sso_clients WHERE client_id=?').bind(client).first();
 if(!row||row.redirect_uris!==redirects||row.allowed_scopes!==scopes||row.enabled!==1)throw new Error('Conflicting registration');
 return {clientId:client,redirectUri:redirect,scopes};
}
export async function revokeSubjectClientTokens(env,actor,clientId) {
 if(env.DEPLOYMENT_ENV!=='staging'||!actor?.id||!clientId||clientId!==env.REGISTRY_OIDC_CLIENT_ID)throw new Error('Forbidden');
 const now=new Date().toISOString();
 await env.DB.batch([
 env.DB.prepare('UPDATE sso_refresh_tokens SET revoked_at=? WHERE user_id=? AND client_id=? AND revoked_at IS NULL').bind(now,actor.id,clientId),
 env.DB.prepare('UPDATE sso_access_tokens SET revoked_at=? WHERE user_id=? AND client_id=? AND revoked_at IS NULL').bind(now,actor.id,clientId)
 ]);
}
