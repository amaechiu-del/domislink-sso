// Experimental only; not mounted in the approved gateway.
export async function revokeFamily(db,{familyId,clientId,subject,now}){
 if(!familyId||!clientId||!subject||!now)throw new Error('Missing family binding');
 return db.prepare('UPDATE experimental_token_families SET revoked_at=COALESCE(revoked_at,?) WHERE id=? AND client_id=? AND subject=? RETURNING id').bind(now,familyId,clientId,subject).first();
}
export async function claimFamilyRotation(db,{familyId,clientId,subject,generation}){
 if(!familyId||!clientId||!subject||!Number.isSafeInteger(generation)||generation<0)throw new Error('Invalid rotation binding');
 return db.prepare('UPDATE experimental_token_families SET generation=generation+1 WHERE id=? AND client_id=? AND subject=? AND generation=? AND revoked_at IS NULL RETURNING generation').bind(familyId,clientId,subject,generation).first();
}
