// Experimental only; inputs must be authenticated and token hashes computed by gateway.
export async function rotateFamily(db,{familyId,clientId,subject,generation,oldHash,newHash,now}){
 if(!familyId||!clientId||!subject||!Number.isSafeInteger(generation)||generation<0||!oldHash||!newHash||oldHash===newHash||!now)throw Error('Invalid rotation');
 const result=await db.batch([
 db.prepare("UPDATE experimental_token_families SET generation=generation+1 WHERE id=? AND client_id=? AND subject=? AND generation=? AND revoked_at IS NULL AND EXISTS(SELECT 1 FROM experimental_family_tokens WHERE family_id=? AND generation=? AND token_hash=? AND revoked_at IS NULL)").bind(familyId,clientId,subject,generation,familyId,generation,oldHash),
 db.prepare("UPDATE experimental_family_tokens SET revoked_at=? WHERE token_hash=? AND changes()=1").bind(now,oldHash),
 db.prepare("INSERT INTO experimental_family_tokens(token_hash,family_id,generation) SELECT ?,?,? WHERE changes()=1").bind(newHash,familyId,generation+1)
 ]);
 return result[2].meta.changes===1;
}
export async function revokePersistedFamily(db,{familyId,clientId,subject,now}){
 const result=await db.batch([
 db.prepare("UPDATE experimental_token_families SET revoked_at=COALESCE(revoked_at,?) WHERE id=? AND client_id=? AND subject=?").bind(now,familyId,clientId,subject),
 db.prepare("UPDATE experimental_family_tokens SET revoked_at=COALESCE(revoked_at,?) WHERE family_id=? AND EXISTS(SELECT 1 FROM experimental_token_families WHERE id=? AND client_id=? AND subject=? AND revoked_at IS NOT NULL)").bind(now,familyId,familyId,clientId,subject)
 ]);
 return result[0].meta.changes===1;
}
