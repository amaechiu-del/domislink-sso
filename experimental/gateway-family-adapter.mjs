// Isolated gateway candidate adapter; never mounted on approved gateway.
// Caller must authenticate client and subject before invoking.
import {rotateFamily,revokePersistedFamily} from './token-family-persistence.mjs';
const hash=async token=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(token))),x=>x.toString(16).padStart(2,'0')).join('');
function guard(env,identity){
 if(env.DEPLOYMENT_ENV!=='local-family-experiment'||!env.DB||!identity||typeof identity.clientId!=='string'||!identity.clientId||typeof identity.subject!=='string'||!identity.subject)throw Error('Isolated authenticated context required');
}
export function familyGateway(env,identity){
 guard(env,identity);
 const {clientId,subject}=identity,db=env.DB;
 return {
 async issue(familyId,token){
 if(!familyId||typeof token!=='string'||token.length<32)throw Error('Invalid issuance');
 await db.batch([db.prepare('INSERT INTO experimental_token_families(id,client_id,subject) VALUES(?,?,?)').bind(familyId,clientId,subject),db.prepare('INSERT INTO experimental_family_tokens(token_hash,family_id,generation) VALUES(?,?,0)').bind(await hash(token),familyId)]);
 },
 async rotate(familyId,generation,oldToken,newToken){
 if(typeof oldToken!=='string'||typeof newToken!=='string'||oldToken.length<32||newToken.length<32)throw Error('Invalid token');
 return rotateFamily(db,{familyId,clientId,subject,generation,oldHash:await hash(oldToken),newHash:await hash(newToken),now:new Date().toISOString()});
 },
 async revoke(familyId){return revokePersistedFamily(db,{familyId,clientId,subject,now:new Date().toISOString()});}
 };
}
