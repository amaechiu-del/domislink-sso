const valid=v=>typeof v==='string'&&/^[A-Za-z0-9:_-]{1,128}$/.test(v);
export function serviceRepository(db){
 return {async loadAuthorization({clientId,credentialId,audience}){
 if(![clientId,credentialId,audience].every(valid))return null;
 const results=await db.batch([
 db.prepare('SELECT client_id AS clientId,subject,enabled FROM sso_service_clients WHERE client_id=?').bind(clientId),
 db.prepare('SELECT client_id AS clientId,credential_id AS credentialId,secret_digest AS secretDigest,created_at AS createdAt,expires_at AS expiresAt,revoked_at AS revokedAt FROM sso_service_credentials WHERE client_id=? AND credential_id=?').bind(clientId,credentialId),
 db.prepare('SELECT client_id AS clientId,audience,scope FROM sso_service_permissions WHERE client_id=? AND audience=? LIMIT 101').bind(clientId,audience)
 ]);
 if(results.length!==3||results.some(r=>r.success!==true||!Array.isArray(r.results)))throw Error('database unavailable');
 const [clients,credentials,permissions]=results.map(r=>r.results);
 if(clients.length!==1||credentials.length!==1||permissions.length>100)return null;
 return {client:{...clients[0],enabled:clients[0].enabled===1},record:credentials[0],grants:permissions};
 }};
}
