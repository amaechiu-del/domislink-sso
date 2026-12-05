export const activeCredential = `EXISTS (
  SELECT 1 FROM sso_clients c
  LEFT JOIN sso_confidential_clients s ON s.client_id=c.client_id
  WHERE c.client_id=? AND c.enabled=1 AND s.secret_hash IS ?
)`;

export async function rotateRefresh(db, {
  oldHash, clientId, userId, scope, nextHash, accessHash, now, accessExpiry, refreshExpiry,
  credentialHash = null
}) {
  if (!oldHash || !nextHash || oldHash === nextHash) throw new Error('Invalid rotation');
  const result = await db.batch([
    db.prepare(`UPDATE sso_refresh_tokens
      SET revoked_at=?,rotated_to_hash=?,family_id=COALESCE(family_id,token_hash)
      WHERE token_hash=? AND client_id=? AND user_id=? AND scope=?
        AND revoked_at IS NULL AND rotated_to_hash IS NULL AND expires_at>?
        AND EXISTS(SELECT 1 FROM users WHERE id=? AND status='active')
        AND ${activeCredential} RETURNING token_hash`)
      .bind(now, nextHash, oldHash, clientId, userId, scope, now, userId, clientId, credentialHash),
    db.prepare(`INSERT INTO sso_refresh_tokens(token_hash,client_id,user_id,scope,expires_at,family_id)
      SELECT ?,client_id,user_id,scope,?,family_id FROM sso_refresh_tokens
      WHERE token_hash=? AND rotated_to_hash=? AND changes()=1`)
      .bind(nextHash, refreshExpiry, oldHash, nextHash),
    db.prepare(`INSERT INTO sso_access_tokens(token_hash,client_id,user_id,scope,expires_at,family_id)
      SELECT ?,client_id,user_id,scope,?,family_id FROM sso_refresh_tokens
      WHERE token_hash=? AND changes()=1`)
      .bind(accessHash, accessExpiry, nextHash)
  ]);
  return result[0]?.results?.length === 1;
}

export async function revokeRefreshFamily(db, {tokenHash, clientId, credentialHash, now, replayOnly = false}) {
  const replay = replayOnly ? 'AND rotated_to_hash IS NOT NULL AND expires_at>?' : '';
  const family = `SELECT family_id FROM sso_refresh_tokens
    WHERE token_hash=? AND client_id=? ${replay}`;
  const familyBindings = replayOnly ? [tokenHash, clientId, now] : [tokenHash, clientId];
  const proof = [clientId, credentialHash];
  await db.batch([
    db.prepare(`UPDATE sso_access_tokens SET revoked_at=?
      WHERE client_id=? AND revoked_at IS NULL
        AND (token_hash=? OR family_id=(${family})) AND ${activeCredential}`)
      .bind(now, clientId, replayOnly ? null : tokenHash, ...familyBindings, ...proof),
    db.prepare(`UPDATE sso_refresh_tokens SET revoked_at=?
      WHERE client_id=? AND revoked_at IS NULL
        AND (token_hash=? OR family_id=(${family})) AND ${activeCredential}`)
      .bind(now, clientId, replayOnly ? null : tokenHash, ...familyBindings, ...proof)
  ]);
}
