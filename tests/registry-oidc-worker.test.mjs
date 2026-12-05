import assert from 'node:assert/strict';
import {createHash, createPublicKey, generateKeyPairSync, randomUUID, verify} from 'node:crypto';
import test from 'node:test';
import {applySqlFile, identityMigrations, localWorker, LocalResponse} from './local-worker-fixture.mjs';

const issuer = 'https://domislink-sso-registry-staging.example.workers.dev';
const callback = 'https://domislink-onelink-staging.example.workers.dev/api/auth/callback';
const registryClient = 'dl_registry';
const audit = 'migrations/0005_registry_registration_audit.sql';
const privateKeys = generateKeyPairSync('rsa', {
  modulusLength: 2048,
  privateKeyEncoding: {type: 'pkcs8', format: 'pem'},
  publicKeyEncoding: {type: 'spki', format: 'pem'}
});
const sha = value => createHash('sha256').update(value).digest('base64url');
const count = async (db, table) => (await db.prepare('SELECT count(*) AS n FROM ' + table).first()).n;
const verifier = '0123456789abcdefghijklmnopqrstuvwxyzABCDEFG';
const codeChallenge = createHash('sha256').update(verifier).digest('base64url');

async function fixture(t, {bindings = {}, installAudit = true} = {}) {
  const {db, call} = await localWorker(t, {
    origin: issuer,
    migrations: [
      ...identityMigrations, ...(installAudit ? [audit] : []),
      'migrations/0006_confidential_clients.sql', 'migrations/0011_token_families.sql'
    ],
    bindings: {
      DEPLOYMENT_ENV: 'staging', APP_ORIGIN: issuer, SSO_ISSUER: issuer,
      REGISTRY_OIDC_CLIENT_ID: registryClient, REGISTRY_OIDC_REDIRECT_URI: callback,
      REGISTRY_ACCESS_GRANTS: JSON.stringify({admin: 'admin', reader: 'reader'}),
      OIDC_KEY_ID: 'e04-local-fixture',
      OIDC_PRIVATE_KEY_PEM: privateKeys.privateKey, OIDC_PUBLIC_KEY_PEM: privateKeys.publicKey,
      ...bindings
    },
    outboundService: () => new LocalResponse(null, {status: 502})
  });
  const sessions = Object.fromEntries(['admin', 'reader', 'other'].map(subject => [subject, randomUUID()]));
  for (const [subject, token] of Object.entries(sessions)) {
    await db.prepare("INSERT INTO users(id,email,full_name,email_verified_at) VALUES(?,?,?,'2026-01-01')").bind(subject, subject + '@example.test', subject).run();
    await db.prepare("INSERT INTO sso_sessions(id,token_hash,user_id,created_at,expires_at) VALUES(?,?,?,'2026-01-01','2099-01-01')").bind(subject, sha(token), subject).run();
  }
  const cookie = subject => 'dl_sso_session=' + sessions[subject];
  const operation = (path, subject, headers = {}) => call(path, {
    method: 'POST', headers: {
      Origin: issuer, 'X-DomisLink-Intent': 'registry', ...(subject ? {Cookie: cookie(subject)} : {}), ...headers
    }
  });
  const register = (subject, headers) => operation('/admin/registry/register', subject, headers);
  const authorize = (subject, overrides = {}) => call('/oauth/authorize?' + new URLSearchParams({
    response_type: 'code', client_id: registryClient, redirect_uri: callback, code_challenge: codeChallenge,
    code_challenge_method: 'S256', state: 'fixture-state', nonce: 'fixture-nonce', scope: 'openid profile email',
    ...overrides
  }), {headers: {Cookie: cookie(subject)}});
  const postToken = form => call('/oauth/token', {
    method: 'POST', headers: {'Content-Type': 'application/x-www-form-urlencoded'},
    body: (form instanceof URLSearchParams ? form : new URLSearchParams(form)).toString()
  });
  const exchange = (code, overrides = {}) => postToken({
    grant_type: 'authorization_code', client_id: registryClient, code, redirect_uri: callback,
    code_verifier: verifier, ...overrides
  });
  const refresh = (token, clientId = registryClient) => postToken({
    grant_type: 'refresh_token', client_id: clientId, refresh_token: token
  });
  return {db, call, authorize, register, operation, exchange, refresh, postToken};
}

async function codeFrom(response) {
  assert.equal(response.status, 302, await response.clone().text());
  const location = new URL(response.headers.get('location'));
  assert.equal(location.searchParams.get('state'), 'fixture-state');
  return location.searchParams.get('code');
}

async function jsonSuccess(response) {
  assert.equal(response.status, 200, await response.clone().text());
  return response.json();
}

async function verifyJwt(jwt, jwk) {
  const [header, payload, signature] = jwt.split('.');
  assert.deepEqual(JSON.parse(Buffer.from(header, 'base64url')), {alg: 'RS256', typ: 'JWT', kid: jwk.kid});
  assert.ok(verify('RSA-SHA256', Buffer.from(header + '.' + payload),
    createPublicKey({key: jwk, format: 'jwk'}), Buffer.from(signature, 'base64url')));
  return JSON.parse(Buffer.from(payload, 'base64url'));
}

test('staging registration checks active administrator and same-origin intent and adds only its audit schema', async t => {
  const {db, register} = await fixture(t, {installAudit: false});
  assert.equal((await register()).status, 401);
  assert.equal((await register('reader')).status, 403);
  assert.equal((await register('admin', {Origin: 'https://other.example.test'})).status, 403);
  assert.equal((await register('admin', {'X-DomisLink-Intent': ''})).status, 403);
  assert.equal((await register('admin')).status, 403);
  assert.equal(await count(db, 'sso_clients'), 0);
  await applySqlFile(db, audit);
  const registrations = await Promise.all([register('admin'), register('admin')]);
  for (const response of registrations) {
    assert.deepEqual(await jsonSuccess(response), {clientId: registryClient, redirectUri: callback, scopes: 'openid profile email'});
  }
  assert.equal(await count(db, 'sso_registry_registration_audit'), 1);
  assert.equal(await count(db, 'users'), 3);
  assert.equal(await count(db, 'sso_sessions'), 3);
});

test('Registry operations and JWT issuance are confined to the exact staging contract', async t => {
  const {db, register} = await fixture(t, {bindings: {
    SSO_ISSUER: 'https://sso.domislink.com',
    REGISTRY_OIDC_REDIRECT_URI: 'https://domislink-onelink-staging.other.workers.dev/api/auth/callback'
  }});
  assert.equal((await register('admin')).status, 403);
  assert.equal(await count(db, 'sso_clients'), 0);
});

test('OIDC signs isolated Registry and identity audiences for authorized subjects and rejects replay', async t => {
  const {db, call, authorize, register, exchange, refresh, postToken} = await fixture(t);
  await jsonSuccess(await register('admin'));
  const discovery = await jsonSuccess(await call('/.well-known/openid-configuration'));
  assert.equal(discovery.issuer, issuer);
  assert.equal(discovery.token_endpoint, issuer + '/oauth/token');
  const {keys: [jwk]} = await jsonSuccess(await call('/oauth/jwks'));
  assert.equal(jwk.d, undefined);
  assert.equal(jwk.kid, 'e04-local-fixture');
  assert.equal((await authorize('admin', {redirect_uri: 'https://other.example.test/api/auth/callback'})).status, 400);
  const adminCode = await codeFrom(await authorize('admin'));
  assert.equal((await exchange(adminCode, {code_verifier: 'a'.repeat(43)})).status, 400);
  const duplicate = new URLSearchParams({grant_type: 'authorization_code', client_id: registryClient,
    code: adminCode, redirect_uri: callback, code_verifier: verifier});
  duplicate.append('client_id', 'dl_unrelated');
  assert.equal((await postToken(duplicate)).status, 400);
  const admin = await jsonSuccess(await exchange(adminCode));
  assert.equal((await exchange(adminCode)).status, 400);
  const adminId = await verifyJwt(admin.id_token, jwk);
  const adminAccess = await verifyJwt(admin.access_token, jwk);
  assert.equal(adminId.aud, registryClient);
  assert.equal(adminId.nonce, 'fixture-nonce');
  assert.equal(adminId.sub, 'admin');
  assert.equal(adminAccess.iss, issuer);
  assert.equal(adminAccess.aud, 'domislink-central-services-registry');
  assert.equal(adminAccess.sub, 'admin');
  assert.equal(adminAccess.scope, 'services:read services:write');
  assert.deepEqual(adminAccess.roles, ['domislink:services:admin']);
  assert.equal(admin.expires_in, 300);
  const reader = await jsonSuccess(await exchange(await codeFrom(await authorize('reader'))));
  const readerAccess = await verifyJwt(reader.access_token, jwk);
  assert.equal(readerAccess.sub, 'reader');
  assert.equal(readerAccess.scope, 'services:read');
  assert.deepEqual(readerAccess.roles, []);
  const blockedCode = await codeFrom(await authorize('other'));
  assert.equal((await exchange(blockedCode)).status, 403);
  assert.equal(await count(db, 'sso_access_tokens'), 2);
  assert.equal(await count(db, 'sso_refresh_tokens'), 2);

  const rotations = await Promise.all([refresh(admin.refresh_token), refresh(admin.refresh_token)]);
  assert.deepEqual(rotations.map(response => response.status).sort(), [200, 400]);
  const rotated = await jsonSuccess(rotations.find(response => response.status === 200));
  const rotatedJwt = await verifyJwt(rotated.access_token, jwk);
  assert.equal(rotatedJwt.sub, 'admin');
  assert.equal(rotatedJwt.scope, 'services:read services:write');
  assert.notEqual(rotated.refresh_token, admin.refresh_token);
  assert.equal((await refresh(rotated.refresh_token)).status, 400);
  assert.equal((await refresh(reader.refresh_token)).status, 200);
});

test('staging self-revocation wins against refresh and keeps other subjects and legacy clients isolated', async t => {
  const {db, authorize, register, operation, exchange, refresh, call} = await fixture(t);
  await jsonSuccess(await register('admin'));
  const admin = await jsonSuccess(await exchange(await codeFrom(await authorize('admin'))));
  const reader = await jsonSuccess(await exchange(await codeFrom(await authorize('reader'))));
  await db.prepare("INSERT INTO sso_clients(client_id,client_name,redirect_uris,allowed_scopes,enabled,created_at) VALUES('dl_legacy','Legacy','[]','openid email',1,CURRENT_TIMESTAMP)").run();
  await db.prepare("INSERT INTO sso_refresh_tokens(token_hash,client_id,user_id,scope,expires_at) VALUES(?,'dl_legacy','admin','openid email','2099')").bind(sha('legacy-refresh')).run();
  const [rotated, revoked] = await Promise.all([refresh(admin.refresh_token), operation('/auth/registry/revoke', 'admin')]);
  await jsonSuccess(revoked);
  assert.ok([200, 400].includes(rotated.status));
  if (rotated.status === 200) {
    const successor = await rotated.json();
    assert.equal((await refresh(successor.refresh_token)).status, 400);
  }
  assert.equal((await refresh(admin.refresh_token)).status, 400);
  assert.equal((await refresh(reader.refresh_token)).status, 200);
  const legacy = await jsonSuccess(await refresh('legacy-refresh', 'dl_legacy'));
  assert.equal(legacy.access_token.includes('.'), false);
  const userInfo = await jsonSuccess(await call('/oauth/userinfo', {headers: {Authorization: 'Bearer ' + legacy.access_token}}));
  assert.equal(userInfo.sub, 'admin');
  assert.equal(userInfo.aud, 'dl_legacy');
  assert.equal(userInfo.email, 'admin@example.test');
  const revokedLegacy = await call('/oauth/revoke', {
    method: 'POST', headers: {'Content-Type': 'application/x-www-form-urlencoded'},
    body: new URLSearchParams({token: legacy.refresh_token, client_id: 'dl_legacy'}).toString()
  });
  await jsonSuccess(revokedLegacy);
  assert.equal((await refresh(legacy.refresh_token, 'dl_legacy')).status, 400);
});

test('D1 rolls back code exchange and refresh rotation after a token insert failure', async t => {
  const {db, authorize, register, exchange, refresh} = await fixture(t);
  await jsonSuccess(await register('admin'));
  const code = await codeFrom(await authorize('admin'));
  const rejectWrites = () => db.prepare("CREATE TRIGGER fail_access BEFORE INSERT ON sso_access_tokens BEGIN SELECT RAISE(ABORT,'fixture rollback'); END").run();
  await rejectWrites();
  assert.equal((await exchange(code)).status, 503);
  assert.equal((await db.prepare('SELECT used_at FROM sso_authorization_codes WHERE code_hash=?').bind(sha(code)).first()).used_at, null);
  assert.equal(await count(db, 'sso_refresh_tokens'), 0);
  await db.prepare('DROP TRIGGER fail_access').run();
  const original = await jsonSuccess(await exchange(code));
  await rejectWrites();
  assert.equal((await refresh(original.refresh_token)).status, 503);
  const retained = await db.prepare('SELECT revoked_at,rotated_to_hash FROM sso_refresh_tokens WHERE token_hash=?').bind(sha(original.refresh_token)).first();
  assert.deepEqual(retained, {revoked_at: null, rotated_to_hash: null});
  assert.equal(await count(db, 'sso_refresh_tokens'), 1);
  await db.prepare('DROP TRIGGER fail_access').run();
  await db.prepare('UPDATE sso_clients SET enabled=0 WHERE client_id=?').bind(registryClient).run();
  assert.equal((await refresh(original.refresh_token)).status, 401);
  await db.prepare('UPDATE sso_clients SET enabled=1 WHERE client_id=?').bind(registryClient).run();
  assert.equal((await refresh(original.refresh_token)).status, 200);
});
