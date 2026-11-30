const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const statuses = new Set(['sent', 'delivery_delayed', 'delivered', 'failed', 'bounced', 'suppressed', 'complained']);
const eventTag = 'domislink_event_id';
const encoder = new TextEncoder();
const maxBodyBytes = 65536;

function decodeBase64(value) {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(value)) return null;
  try {
    return Uint8Array.from(atob(value), character => character.charCodeAt(0));
  } catch {
    return null;
  }
}

async function readSignedBody(request) {
  if (!request.body || Number(request.headers.get('content-length')) > maxBodyBytes) return null;
  const reader = request.body.getReader();
  const bytes = new Uint8Array(maxBodyBytes);
  let length = 0;
  try {
    while (true) {
      const {done, value} = await reader.read();
      if (done) return bytes.subarray(0, length);
      if (value.length + length > maxBodyBytes) {
        await reader.cancel();
        return null;
      }
      bytes.set(value, length);
      length += value.length;
    }
  } finally {
    reader.releaseLock();
  }
}

async function verifiedWebhook(request, keyBytes, now) {
  const id = request.headers.get('svix-id') || '';
  const timestamp = request.headers.get('svix-timestamp') || '';
  const signatures = request.headers.get('svix-signature') || '';
  if (!/^msg_[A-Za-z0-9]{1,120}$/.test(id) || !/^\d{1,12}$/.test(timestamp) ||
      Math.abs(Math.floor(now / 1000) - Number(timestamp)) > 300 ||
      !signatures || signatures.length > 2048) return null;

  const body = await readSignedBody(request);
  if (!body) return null;
  const prefix = encoder.encode(id + '.' + timestamp + '.');
  const signedBytes = new Uint8Array(prefix.length + body.length);
  signedBytes.set(prefix);
  signedBytes.set(body, prefix.length);
  const key = await crypto.subtle.importKey('raw', keyBytes, {name: 'HMAC', hash: 'SHA-256'}, false, ['verify']);
  for (const signature of signatures.split(/\s+/)) {
    if (!signature.startsWith('v1,')) continue;
    const decoded = decodeBase64(signature.slice(3));
    if (decoded?.length !== 32 || !await crypto.subtle.verify('HMAC', key, decoded, signedBytes)) continue;
    try {
      return {id, payload: JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(body))};
    } catch {
      return null;
    }
  }
  return null;
}

async function persistProviderEvent(db, {eventKey, eventId, providerId, status, source, occurredAt}) {
  // A provider ID can be associated only by a recorded receipt or the provider's
  // copy of our server-generated event tag. Both writes roll back together.
  const statement = db.prepare(`
    INSERT INTO central_email_provider_events(event_key,event_id,provider_id,status,source,occurred_at)
    SELECT ?,r.event_id,?,?,?,? FROM central_email_requests r
    WHERE r.event_id=COALESCE(?, (SELECT event_id FROM central_email_receipts WHERE provider_id=?))
      AND r.status IN ('submitting','uncertain','accepted')
      AND NOT EXISTS(SELECT 1 FROM central_email_receipts
        WHERE (event_id=r.event_id AND provider_id<>?) OR (provider_id=? AND event_id<>r.event_id))
    ON CONFLICT(event_key) DO NOTHING`).bind(eventKey, providerId, status, source, occurredAt, eventId, providerId, providerId, providerId);
  const receipt = db.prepare(`
    INSERT INTO central_email_receipts(event_id,provider_id)
    SELECT event_id,provider_id FROM central_email_provider_events WHERE event_key=? AND provider_id=?
    ON CONFLICT(event_id) DO NOTHING`).bind(eventKey, providerId);
  await db.batch([statement, receipt]);
}

function reply(status, extra = {}) {
  return new Response(null, {status, headers: {'Cache-Control': 'no-store', ...extra}});
}

export async function handleResendWebhook(request, env, now = Date.now()) {
  if (env.CENTRAL_EMAIL_DELIVERY_ENABLED !== 'true') return reply(404);
  if (request.method !== 'POST') return reply(405, {Allow: 'POST'});
  const secret = env.RESEND_WEBHOOK_SECRET;
  const keyBytes = typeof secret === 'string' && secret.startsWith('whsec_') && decodeBase64(secret.slice(6));
  if (!keyBytes || keyBytes.length < 16) return reply(503);

  let event;
  try {
    event = await verifiedWebhook(request, keyBytes, now);
  } catch {
    return reply(400);
  }
  if (!event) return reply(400);
  const {payload} = event;
  const status = typeof payload?.type === 'string' && payload.type.startsWith('email.') && payload.type.slice(6);
  if (!statuses.has(status)) return reply(200);
  const providerId = payload.data?.email_id;
  const occurred = typeof payload.created_at === 'string' && Date.parse(payload.created_at);
  const claimedId = payload.data?.tags?.[eventTag];
  if (typeof providerId !== 'string' || !uuid.test(providerId) || !Number.isFinite(occurred) ||
      (claimedId !== undefined && (typeof claimedId !== 'string' || !uuid.test(claimedId)))) return reply(400);

  try {
    await persistProviderEvent(env.DB, {eventKey: event.id, eventId: claimedId ?? null,
      providerId, status, source: 'webhook', occurredAt: new Date(occurred).toISOString()});
  } catch {
    return reply(503);
  }
  return reply(200);
}

// Internal reconciliation for an operator-provided Resend ID. Known receipts
// are sufficient for historical records that predate the event tag.
export async function reconcileProviderEmail(env, eventId, providerId, fetcher = fetch) {
  if (typeof eventId !== 'string' || !uuid.test(eventId) ||
      typeof providerId !== 'string' || !uuid.test(providerId)) throw Error('email_invalid_reconciliation_id');
  const row = await env.DB.prepare(`
    SELECT r.status,receipt.provider_id FROM central_email_requests r
    LEFT JOIN central_email_receipts receipt ON receipt.event_id=r.event_id WHERE r.event_id=?`).bind(eventId).first();
  if (!row || !['submitting', 'uncertain', 'accepted'].includes(row.status) ||
      (row.provider_id && row.provider_id !== providerId)) return {status: 'unmatched'};

  const key = env.RESEND_READ_API_KEY;
  if (typeof key !== 'string' || !/^re_[A-Za-z0-9_-]+$/.test(key)) throw Error('email_provider_read_unconfigured');
  let message;
  try {
    const response = await fetcher('https://api.resend.com/emails/' + providerId, {
      method: 'GET', redirect: 'manual', signal: AbortSignal.timeout(10000),
      headers: {Authorization: 'Bearer ' + key}
    });
    if (!response.ok) return {status: 'unavailable'};
    message = await response.json();
  } catch {
    return {status: 'unavailable'};
  }
  if (message?.object !== 'email' || message.id !== providerId || !statuses.has(message.last_event)) return {status: 'unverified'};
  const tags = Array.isArray(message.tags) ? message.tags.filter(tag => tag?.name === eventTag) : [];
  if ((!row.provider_id || tags.length) && (tags.length !== 1 || tags[0].value !== eventId)) return {status: 'unmatched'};

  await persistProviderEvent(env.DB, {eventKey: 'lookup:' + providerId + ':' + message.last_event,
    eventId, providerId, status: message.last_event, source: 'lookup', occurredAt: null});
  const status = await env.DB.prepare(`
    SELECT d.delivery_status FROM central_email_delivery_status d
    JOIN central_email_receipts receipt ON receipt.event_id=d.event_id
    WHERE d.event_id=? AND receipt.provider_id=?`).bind(eventId, providerId).first();
  return status ? {status: 'reconciled', event_id: eventId, delivery_status: status.delivery_status} : {status: 'unmatched'};
}
