// Gateway-only service. Actor must originate from the gateway's verified session lookup.
export function registryRole(subject, raw) {
  try {
    const grants = JSON.parse(raw);
    if (!grants || Array.isArray(grants) || typeof grants !== 'object' ||
        typeof subject !== 'string' || !subject || !Object.hasOwn(grants, subject)) return null;
    return ['reader', 'admin'].includes(grants[subject]) ? grants[subject] : null;
  } catch {
    return null;
  }
}

export function registryStagingContract(env) {
  if (env.DEPLOYMENT_ENV !== 'staging') return null;
  const account = /^https:\/\/domislink-sso-registry-staging\.([a-z0-9-]+)\.workers\.dev$/.exec(env.SSO_ISSUER || '')?.[1];
  const clientId = env.REGISTRY_OIDC_CLIENT_ID;
  if (!account || typeof clientId !== 'string' || !/^dl_[A-Za-z0-9_-]+$/.test(clientId)) return null;
  const redirectUri = 'https://domislink-onelink-staging.' + account + '.workers.dev/api/auth/callback';
  return env.REGISTRY_OIDC_REDIRECT_URI === redirectUri ? {clientId, redirectUri} : null;
}

export async function registerRegistryClient(env, actor) {
  const contract = registryStagingContract(env);
  if (!contract || registryRole(actor?.id, env.REGISTRY_ACCESS_GRANTS) !== 'admin') throw new Error('Forbidden');

  const {clientId, redirectUri} = contract;
  const redirects = JSON.stringify([redirectUri]), scopes = 'openid profile email';
  // Registration and its audit event share a transaction. A retry adds no audit row.
  await env.DB.batch([
    env.DB.prepare('INSERT INTO sso_clients(client_id,client_name,redirect_uris,allowed_scopes,enabled,created_at) VALUES(?,?,?,?,1,CURRENT_TIMESTAMP) ON CONFLICT(client_id) DO NOTHING').bind(clientId, 'DomisLink Registry staging', redirects, scopes),
    env.DB.prepare("INSERT INTO sso_registry_registration_audit(client_id,actor_subject,action,created_at) SELECT ?,?,'register',CURRENT_TIMESTAMP WHERE changes()=1").bind(clientId, actor.id)
  ]);
  const row = await env.DB.prepare('SELECT redirect_uris,allowed_scopes,enabled FROM sso_clients WHERE client_id=?').bind(clientId).first();
  if (!row || row.redirect_uris !== redirects || row.allowed_scopes !== scopes || row.enabled !== 1) throw new Error('Conflicting registration');
  return {clientId, redirectUri, scopes};
}

export async function revokeSubjectClientTokens(env, actor, clientId) {
  const contract = registryStagingContract(env);
  if (!contract || !actor?.id || clientId !== contract.clientId) throw new Error('Forbidden');
  const now = new Date().toISOString();
  await env.DB.batch([
    env.DB.prepare('UPDATE sso_refresh_tokens SET revoked_at=? WHERE user_id=? AND client_id=? AND revoked_at IS NULL').bind(now, actor.id, clientId),
    env.DB.prepare('UPDATE sso_access_tokens SET revoked_at=? WHERE user_id=? AND client_id=? AND revoked_at IS NULL').bind(now, actor.id, clientId)
  ]);
}
