// A unique successor hash is the transaction's compare-and-swap marker.
export async function rotateRefresh(db,{oldHash,clientId,userId,scope,nextHash,accessHash,now,accessExpiry,refreshExpiry}){
 if(!oldHash||!nextHash||oldHash===nextHash)throw new Error('Invalid rotation');
 const result=await db.batch([
 db.prepare("UPDATE sso_refresh_tokens SET revoked_at=?,rotated_to_hash=? WHERE token_hash=? AND client_id=? AND user_id=? AND scope=? AND revoked_at IS NULL AND rotated_to_hash IS NULL AND expires_at>? AND EXISTS(SELECT 1 FROM users WHERE id=? AND status='active')").bind(now,nextHash,oldHash,clientId,userId,scope,now,userId),
 db.prepare("INSERT INTO sso_refresh_tokens(token_hash,client_id,user_id,scope,expires_at) SELECT ?,client_id,user_id,scope,? FROM sso_refresh_tokens WHERE token_hash=? AND rotated_to_hash=? AND changes()=1").bind(nextHash,refreshExpiry,oldHash,nextHash),
 db.prepare("INSERT INTO sso_access_tokens(token_hash,client_id,user_id,scope,expires_at) SELECT ?,client_id,user_id,scope,? FROM sso_refresh_tokens WHERE token_hash=? AND changes()=1").bind(accessHash,accessExpiry,nextHash)
 ]);
 return result[0].meta.changes===1;
}
