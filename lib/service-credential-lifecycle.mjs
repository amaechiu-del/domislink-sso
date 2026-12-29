import {generateServiceCredential} from './service-credentials.mjs';
const valid=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{1,128}$/.test(v);
const authorized=(principal,clientId)=>principal?.authenticated===true&&principal.canManageServiceCredentials===true&&principal.clientId===clientId&&valid(clientId);
export async function registerCredential({db,principal,clientId,pepper,now=Date.now(),ttlMs}={}){
 if(!authorized(principal,clientId))return null;
 const {secret,record}=await generateServiceCredential({clientId,pepper,now,ttlMs});
 const result=await db.prepare('INSERT INTO sso_service_credentials(client_id,credential_id,secret_digest,created_at,expires_at) SELECT client_id,?,?,?,? FROM sso_service_clients WHERE client_id=? AND enabled=1').bind(record.credentialId,record.secretDigest,record.createdAt,record.expiresAt,clientId).run();
 if(result.success!==true||result.meta?.changes!==1)return null;
 return {credentialId:record.credentialId,secret,expiresAt:record.expiresAt};
}
export async function revokeCredential({db,principal,clientId,credentialId,now=Date.now()}={}){
 if(!authorized(principal,clientId)||!valid(credentialId)||!Number.isSafeInteger(now)||now<0)return false;
 const result=await db.prepare('UPDATE sso_service_credentials SET revoked_at=COALESCE(revoked_at,?) WHERE client_id=? AND credential_id=? AND created_at<=?').bind(now,clientId,credentialId,now).run();
 return result.success===true&&result.meta?.changes===1;
}
