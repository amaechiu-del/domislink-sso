import assert from 'node:assert/strict';
import {createHmac} from 'node:crypto';
import {readFile} from 'node:fs/promises';
import {createRequire} from 'node:module';
import test from 'node:test';
import {setTimeout} from 'node:timers/promises';
import {reconcileProviderEmail} from '../recovered/email-provider-events.mjs';

const requireWranglerDependency = createRequire(import.meta.resolve('wrangler'));
const {build} = requireWranglerDependency('esbuild');
const {Miniflare, Response: EmulatorResponse, convertV4MiniflareOptions} = requireWranglerDependency('miniflare');
const providerUrl = 'https://api.resend.com/emails';
const origin = 'https://sso.example.test';
const secret = Buffer.from('local-resend-signature-fixture-key');
const providerId = '90123456-1234-1234-1234-123456789abc';
const otherProviderId = '80123456-1234-1234-1234-123456789abc';
const webhookPath = '/webhooks/email/resend';
const candidateName = 'email-provider-events-candidate.sql';
const workerBuild = build({
  entryPoints: ['recovered/index.js'],
  bundle: true, format: 'esm', platform: 'browser', write: false
});

async function applyFile(db, path) {
  const sql = await readFile(new URL('../' + path, import.meta.url), 'utf8');
  const statements = sql.replace(/^--.*$/gm, '').trim().split(/;[ \t]*\r?\n(?=(?:CREATE|DROP|UPDATE|INSERT|ALTER)\s|\r?\n|$)/);
  for (const statement of statements) {
    if (statement.trim()) await db.prepare(statement.trim()).run();
  }
}

async function fixture(t, {installEvents = true, enabled = true} = {}) {
  let outbound = () => new EmulatorResponse(null, {status: 403});
  const outboundCalls = [];
  const options = {
    script: (await workerBuild).outputFiles[0].text,
    modules: true, compatibilityDate: '2025-01-09', compatibilityFlags: ['nodejs_compat'],
    d1Databases: ['DB'],
    bindings: {
      SSO_ISSUER: origin,
      CENTRAL_EMAIL_DELIVERY_ENABLED: String(enabled),
      RESEND_API_KEY: 're_local_fixture',
      RESEND_WEBHOOK_SECRET: 'whsec_' + secret.toString('base64'),
      EMAIL_HMAC_SECRET: 'isolated-runtime-fixture-not-a-deployment-secret',
      CENTRAL_EMAIL_SSO_DAILY_LIMIT: '100',
      CENTRAL_EMAIL_SSO_RECIPIENT_DAILY_LIMIT: '10'
    },
    outboundService: (request) => {outboundCalls.push({url: request.url, method: request.method}); return outbound(request);}
  };
  const runtime = new Miniflare(convertV4MiniflareOptions?.(options) ?? options);
  t.after(() => runtime.dispose());
  const db = await runtime.getD1Database('DB');
  for (const file of ['0001_identity_users.sql', '0002_oidc_core.sql', '0003_identity_methods.sql', '0004_rate_limits.sql']) {
    await applyFile(db, 'migrations/' + file);
  }
  for (const file of ['email-schema-candidate.sql', 'email-receipts-candidate.sql', ...(installEvents ? [candidateName] : [])]) {
    await applyFile(db, 'recovered/' + file);
  }
  return {
    db, outboundCalls,
    call: (path, options) => runtime.dispatchFetch(origin + path, {redirect: 'manual', ...options}),
    setOutbound: handler => {outbound = handler;}
  };
}

function signedEvent({id, eventId, provider = providerId, type = 'delivered',
  occurredAt = new Date().toISOString(), timestamp = Math.floor(Date.now() / 1000), transform = body => body}) {
  const body = JSON.stringify({
    type: 'email.' + type, created_at: occurredAt, data: {
      email_id: provider, to: ['private@example.test'], subject: 'Private fixture',
      ...(eventId ? {tags: {domislink_event_id: eventId}} : {})
    }
  });
  const signature = createHmac('sha256', secret).update(id + '.' + timestamp + '.' + body).digest('base64');
  return {method: 'POST', body: transform(body), headers: {
    'Content-Type': 'application/json', 'svix-id': id, 'svix-timestamp': String(timestamp), 'svix-signature': 'v1,' + signature
  }};
}

const count = async (db, table) => (await db.prepare('SELECT COUNT(*) AS n FROM ' + table).first()).n;
const status = (db, id) => db.prepare('SELECT submission_status,delivery_status,source FROM central_email_delivery_status WHERE event_id=?').bind(id).first();
const start = (call, email) => call('/auth/email/start', {
  method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({email})
});

async function seed(db, id, state) {
  await db.prepare("INSERT INTO central_email_requests(event_id,client_id,retry_key,fingerprint,recipient_digest,day_utc,application_limit,recipient_limit) VALUES(?,'sso',?,?,'fixture-digest','2026-10-01',10,10)").bind(id, id, id).run();
  await db.prepare("UPDATE central_email_requests SET status='submitting' WHERE event_id=?").bind(id).run();
  if (state === 'uncertain') await db.prepare("UPDATE central_email_requests SET status='uncertain' WHERE event_id=?").bind(id).run();
}

test('candidate webhook defaults off in the exact local Worker', async t => {
  const {call, db} = await fixture(t, {enabled: false});
  assert.equal((await call(webhookPath, signedEvent({id: 'msg_disabled'}))).status, 404);
  assert.equal(await count(db, 'central_email_provider_events'), 0);
});

test('Worker handles a signed delivery event before the Resend response and tolerates replay in local D1', async t => {
  const {call, db, setOutbound, outboundCalls} = await fixture(t);
  let eventId;
  let otp;
  let sends = 0;
  setOutbound(async request => {
    assert.equal(request.url, providerUrl);
    assert.equal(request.method, 'POST');
    sends++;
    const message = await request.json();
    eventId = message.tags[0].value;
    otp = message.text.match(/\b\d{6}\b/)[0];
    assert.equal((await call(webhookPath, signedEvent({id: 'msg_early', eventId}))).status, 200);
    return EmulatorResponse.json({id: providerId});
  });
  const response = await start(call, 'signin@example.test');
  assert.equal(response.status, 200, JSON.stringify({body: await response.clone().text(), outboundCalls,
    requests: (await db.prepare('SELECT status FROM central_email_requests').all()).results}));
  assert.equal(sends, 1);
  assert.equal((await call(webhookPath, signedEvent({id: 'msg_early', eventId}))).status, 200);
  assert.equal((await call(webhookPath, signedEvent({id: 'msg_latesent', type: 'sent'}))).status, 200);
  assert.deepEqual(await status(db, eventId), {submission_status: 'accepted', delivery_status: 'delivered', source: 'webhook'});
  assert.equal(await count(db, 'central_email_receipts'), 1);
  assert.equal(await count(db, 'central_email_provider_events'), 2);
  const saved = JSON.stringify((await db.prepare('SELECT * FROM central_email_provider_events').all()).results);
  assert.doesNotMatch(saved, /private@example\.test|Private fixture|signin@example\.test/);
  const verify = () => call('/auth/email/verify', {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({email: 'signin@example.test', code: otp})
  });
  assert.equal((await Promise.all([verify(), verify()])).filter(result => result.status === 200).length, 1);
  assert.equal(await count(db, 'sso_sessions'), 1);
});

test('invalid signatures, stale attempts, and uncorrelated events make no writes in local D1', async t => {
  const {call, db} = await fixture(t);
  assert.equal((await call(webhookPath)).status, 405);
  assert.equal((await call(webhookPath, {method: 'POST', body: '{}'})).status, 400);
  assert.equal((await call(webhookPath, signedEvent({id: 'msg_tampered', transform: value => value + ' '}))).status, 400);
  assert.equal((await call(webhookPath, signedEvent({id: 'msg_stale', timestamp: Math.floor(Date.now() / 1000) - 301}))).status, 400);
  assert.equal((await call(webhookPath, signedEvent({id: 'msg_unrelated'}))).status, 200);
  assert.equal(await count(db, 'central_email_provider_events'), 0);
  assert.equal(await count(db, 'central_email_receipts'), 0);
});

test('event, receipt and acceptance roll back together and signed retry recovers an uncertain request', async t => {
  const {call, db} = await fixture(t);
  const eventId = '10123456-1234-1234-1234-123456789abc';
  await seed(db, eventId, 'uncertain');
  await db.prepare("CREATE TRIGGER reject_accept BEFORE INSERT ON central_email_audit WHEN NEW.status='accepted' BEGIN SELECT RAISE(ABORT,'fixture_failure'); END").run();
  const event = signedEvent({id: 'msg_retry', eventId});
  assert.equal((await call(webhookPath, event)).status, 503);
  assert.equal(await count(db, 'central_email_provider_events'), 0);
  assert.equal(await count(db, 'central_email_receipts'), 0);
  assert.equal((await status(db, eventId)).submission_status, 'uncertain');
  await db.prepare('DROP TRIGGER reject_accept').run();
  assert.equal((await call(webhookPath, event)).status, 200);
  assert.equal((await call(webhookPath, signedEvent({id: 'msg_conflict', eventId, provider: otherProviderId}))).status, 200);
  assert.equal(await count(db, 'central_email_provider_events'), 1);
  assert.equal((await status(db, eventId)).delivery_status, 'delivered');
});

test('historical reconciliation upgrades existing receipts and requires tags to attach orphaned provider IDs', async t => {
  const {call, db} = await fixture(t, {installEvents: false});
  const legacy = '10123456-1234-1234-1234-123456789abc';
  const orphan = '20123456-1234-1234-1234-123456789abc';
  await seed(db, legacy, 'submitting');
  await db.prepare('INSERT INTO central_email_receipts(event_id,provider_id) VALUES(?,?)').bind(legacy, providerId).run();
  await seed(db, orphan, 'uncertain');
  await applyFile(db, 'recovered/' + candidateName);
  const env = {DB: db, RESEND_READ_API_KEY: 're_local_fixture'};
  const lookup = (id, lastEvent, tags = []) => (url, options) => {
    assert.equal(url, providerUrl + '/' + id);
    assert.equal(options.method, 'GET');
    assert.equal(options.redirect, 'manual');
    return Response.json({object: 'email', id, last_event: lastEvent, tags, text: 'not persisted'});
  };
  assert.deepEqual(await reconcileProviderEmail(env, legacy, providerId, lookup(providerId, 'delivered')),
    {status: 'reconciled', event_id: legacy, delivery_status: 'delivered'});
  assert.deepEqual(await reconcileProviderEmail(env, orphan, otherProviderId, lookup(otherProviderId, 'sent')),
    {status: 'unmatched'});
  assert.equal(await count(db, 'central_email_receipts'), 1);
  const tags = [{name: 'domislink_event_id', value: orphan}];
  assert.deepEqual(await reconcileProviderEmail(env, orphan, otherProviderId, lookup(otherProviderId, 'sent', tags)),
    {status: 'reconciled', event_id: orphan, delivery_status: 'sent'});
  assert.equal((await call(webhookPath, signedEvent({id: 'msg_bounced', type: 'bounced'}))).status, 200);
  assert.deepEqual(await reconcileProviderEmail(env, legacy, providerId, lookup(providerId, 'delivered')),
    {status: 'reconciled', event_id: legacy, delivery_status: 'bounced'});
  assert.equal(await count(db, 'central_email_receipts'), 2);
  assert.equal(await count(db, 'central_email_provider_events'), 3);
});

test('Central SSO recovery sends only to the stored verified address, throttles concurrent starts and consumes OTP once', async t => {
  const {call, setOutbound, db, outboundCalls} = await fixture(t);
  await db.prepare(`INSERT INTO users(id,email,full_name,email_verified_at,status)
    VALUES('active','active@example.test','Active','2026-01-02','active'),
      ('unverified','unverified@example.test','Unverified',NULL,'active'),
      ('disabled','disabled@example.test','Disabled','2026-01-02','disabled')`).run();
  await db.prepare("INSERT INTO sso_sessions VALUES ('existing','fixture-hash','active','2026-01-01','2099-01-01')").run();
  const messages = [];
  setOutbound(async request => {
    assert.equal(request.url, providerUrl);
    messages.push(await request.json());
    return EmulatorResponse.json({id: providerId});
  });
  const csrf = async (path) => {
    const response = await call(path);
    return response.headers.get('set-cookie').split(';')[0];
  };
  const post = (path, cookie, form) => call(path, {
    method: 'POST', headers: {Cookie: cookie, 'Content-Type': 'application/x-www-form-urlencoded'},
    body: new URLSearchParams({...form, csrf: decodeURIComponent(cookie.split('=')[1])}).toString()
  });
  const forgot = async email => post('/forgot-password', await csrf('/forgot-password'), {email});
  const active = 'active@example.test';
  for (const [email, response] of await Promise.all([active, active, 'absent@example.test', 'unverified@example.test', 'disabled@example.test']
    .map(async email => [email, await forgot(email)]))) {
    assert.equal(response.status, 303);
    assert.equal(response.headers.get('location'), '/reset-password?email=' + encodeURIComponent(email));
    assert.equal(await response.text(), '');
    assert.equal(response.headers.get('cache-control'), 'no-store');
  }
  for (let attempt = 0; attempt < 100 && !messages.length; attempt++) await setTimeout(20);
  assert.deepEqual(messages.map(message => message.to), [[active]], JSON.stringify({outboundCalls,
    requests: (await db.prepare('SELECT status FROM central_email_requests').all()).results}));
  assert.equal(await count(db, 'sso_verification_challenges'), 1);
  const password = 'local-fixture-new-password';
  const code = messages[0].text.match(/\b\d{6}\b/)[0];
  const resetCookie = await csrf('/reset-password');
  const reset = () => post('/reset-password', resetCookie,
    {email: active, code, newPassword: password, confirmPassword: password});
  assert.equal((await Promise.all([reset(), reset()])).filter(response => response.status === 303).length, 1);
  assert.equal((await reset()).status, 400);
  assert.equal(await count(db, 'sso_sessions'), 0);
  assert.ok((await db.prepare("SELECT password_hash FROM users WHERE id='active'").first()).password_hash);
});
