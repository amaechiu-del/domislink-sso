import {generateServiceCredential} from './service-credentials.mjs';
export async function rotateServiceCredential({repository,principal,clientId,oldCredentialId,pepper,now=Date.now(),ttlMs}={}){
 const valid=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{1,128}$/.test(v);
 if(!valid(clientId)||!valid(oldCredentialId)||principal?.authenticated!==true||principal.canManageServiceCredentials!==true||principal.clientId!==clientId)return null;
 const {secret,record}=await generateServiceCredential({clientId,pepper,now,ttlMs});
 // Repository must atomically insert replacement and retire exactly one active old credential.
 const result=await repository.rotateActiveCredential({clientId,oldCredentialId,replacement:record,now});
 if(result?.committed!==true||result.clientId!==clientId||result.oldCredentialId!==oldCredentialId||result.newCredentialId!==record.credentialId)return null;
 return {credentialId:record.credentialId,secret,expiresAt:record.expiresAt};
}
