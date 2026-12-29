export function rotationRepository(db){
 return {async rotateActiveCredential({clientId,oldCredentialId,replacement,now}){
 if(replacement?.clientId!==clientId||replacement.createdAt!==now||replacement.revokedAt!==null)return null;
 const result=await db.prepare('INSERT INTO sso_service_rotations(client_id,old_credential_id,new_credential_id,secret_digest,created_at,expires_at) VALUES(?,?,?,?,?,?)').bind(clientId,oldCredentialId,replacement.credentialId,replacement.secretDigest,now,replacement.expiresAt).run();
 if(result.success!==true||result.meta?.changes!==1)return null;
 return {committed:true,clientId,oldCredentialId,newCredentialId:replacement.credentialId};
 }};
}
