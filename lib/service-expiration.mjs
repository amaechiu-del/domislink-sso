export async function listCredentialExpirations({db,principal,clientId,now=Date.now(),windowMs=7*86400000}={}){
 if(principal?.authenticated!==true||principal.canManageServiceCredentials!==true||principal.clientId!==clientId||typeof clientId!=='string'||!/^[A-Za-z0-9_-]{1,128}$/.test(clientId)||!Number.isSafeInteger(now)||now<0||!Number.isSafeInteger(windowMs)||windowMs<0||windowMs>30*86400000||!Number.isSafeInteger(now+windowMs))return null;
 const result=await db.prepare('SELECT credential_id AS credentialId,expires_at AS expiresAt FROM sso_service_credentials WHERE client_id=? AND revoked_at IS NULL AND expires_at<=? ORDER BY expires_at,credential_id LIMIT 101').bind(clientId,now+windowMs).all();
 if(result.success!==true||!Array.isArray(result.results))return null;
 return {clientId,truncated:result.results.length>100,credentials:result.results.slice(0,100).map(r=>({credentialId:r.credentialId,expiresAt:r.expiresAt,status:r.expiresAt<=now?'expired':'expiring'}))};
}
