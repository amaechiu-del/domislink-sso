import {issuePayServiceToken} from './pay-service-token.mjs';
import {sha256} from '../security.ts';

export function serviceGrantsEnabled(env) {
  return env.SERVICE_PRINCIPAL_TOKENS_ENABLED === 'true' || env.PAY_SERVICE_TOKENS_ENABLED === 'true';
}

const failure = (error, status) => ({status, body: {error}});

async function countAttempt(db, key, limit, now) {
  const start = Math.floor(now / 60000) * 60000;
  const window = new Date(start).toISOString();
  const expiry = new Date(start + 60000).toISOString();
  return db.prepare(`INSERT INTO sso_rate_limits(rate_key,window_started_at,hits,expires_at)
    VALUES(?,?,1,?) ON CONFLICT(rate_key) DO UPDATE SET
    hits=CASE WHEN window_started_at=excluded.window_started_at THEN hits+1 ELSE 1 END,
    window_started_at=excluded.window_started_at,expires_at=excluded.expires_at
    WHERE window_started_at<>excluded.window_started_at OR hits<? RETURNING hits`)
    .bind(key, window, expiry, limit).first();
}

const enabledPrincipal = `FROM sso_service_principals p
  JOIN sso_clients c ON c.client_id=p.client_id AND c.enabled=1
  WHERE p.client_id=? AND p.secret_hash=? AND p.enabled=1`;

export async function issueServiceGrant(env, request, form, sign) {
  if (!serviceGrantsEnabled(env)) return failure('unsupported_grant_type', 400);
  for (const field of ['grant_type', 'client_id', 'client_secret', 'audience', 'scope']) {
    const values = form.getAll(field);
    if (values.length > 1 || values.some(value => typeof value !== 'string')) {
      return failure('invalid_request', 400);
    }
  }
  const now = Date.now();
  const clientId = form.get('client_id');
  const secret = form.get('client_secret');
  const audience = form.get('audience');
  const scope = form.get('scope');
  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';

  if (!await countAttempt(env.DB, 'service-ip:' + await sha256(ip), 60, now)) {
    return failure('temporarily_unavailable', 429);
  }
  if (clientId === env.PAY_SERVICE_CLIENT_ID && env.PAY_SERVICE_TOKENS_ENABLED === 'true') {
    return issuePayServiceToken(env, form, sign, Math.floor(now / 1000));
  }
  if (env.SERVICE_PRINCIPAL_TOKENS_ENABLED !== 'true') return failure('invalid_client', 401);
  if (!clientId || clientId.length > 128 || !/^[A-Za-z0-9_-]{43,128}$/.test(secret || '')) {
    return failure('invalid_client', 401);
  }

  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(secret)));
  const hash = Array.from(digest, byte => byte.toString(16).padStart(2, '0')).join('');
  const principal = await env.DB.prepare('SELECT p.subject ' + enabledPrincipal).bind(clientId, hash).first();
  if (!principal) return failure('invalid_client', 401);
  if (!audience || audience.length > 128 || !scope || scope.length > 128) return failure('invalid_scope', 400);
  const grant = await env.DB.prepare('SELECT 1 AS allowed FROM sso_service_grants WHERE client_id=? AND audience=? AND scope=?')
    .bind(clientId, audience, scope).first();
  if (!grant) return failure('invalid_scope', 400);
  if (!await countAttempt(env.DB, 'service-client:' + clientId, 20, now)) {
    return failure('temporarily_unavailable', 429);
  }

  const issuedAt = Math.floor(now / 1000);
  const jti = crypto.randomUUID();
  const token = await sign({
    sub: principal.subject, aud: audience, client_id: clientId, scope, token_use: 'service',
    iat: issuedAt, nbf: issuedAt, exp: issuedAt + 300, jti
  });
  const issued = await env.DB.prepare(`INSERT INTO sso_service_issuance(jti,client_id,audience,scope,issued_at)
    SELECT ?,p.client_id,?,?,? ${enabledPrincipal} AND p.subject=?
      AND EXISTS(SELECT 1 FROM sso_service_grants g WHERE g.client_id=p.client_id AND g.audience=? AND g.scope=?)
    RETURNING jti`)
    .bind(jti, audience, scope, issuedAt, clientId, hash, principal.subject, audience, scope).first();
  if (!issued) return failure('invalid_client', 401);
  return {status: 200, body: {access_token: token, token_type: 'Bearer', expires_in: 300, scope}};
}
