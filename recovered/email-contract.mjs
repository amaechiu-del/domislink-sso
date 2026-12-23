// Pure policy contract. Caller must supply authenticated identity and server-owned policy.
export function authorizeEmail(identity, request, policy) {
  if (!identity || identity.token_use !== 'service' || !policy ||
      typeof policy.client_id !== 'string' || identity.client_id !== policy.client_id ||
      policy.enabled !== true || identity.scope !== 'email:send')
    throw new Error('email_forbidden');
  if (!request || typeof request !== 'object' ||
      Object.keys(request).some(k => !['template','recipient','idempotency_key'].includes(k)))
    throw new Error('email_invalid_request');
  if (!Array.isArray(policy.templates) || !policy.templates.includes(request.template) ||
      typeof request.template !== 'string' || !/^[a-z][a-z0-9_-]{1,63}$/.test(request.template))
    throw new Error('email_template_forbidden');
  if (typeof request.recipient !== 'string' || request.recipient.length > 254 ||
      !/^[^\s@<>\x00-\x1f\x7f]+@[^\s@<>\x00-\x1f\x7f]+\.[^\s@<>\x00-\x1f\x7f]+$/.test(request.recipient))
    throw new Error('email_invalid_recipient');
  if (typeof request.idempotency_key !== 'string' || !/^[A-Za-z0-9_-]{16,80}$/.test(request.idempotency_key))
    throw new Error('email_invalid_retry_key');
  if (!Number.isSafeInteger(policy.daily_limit) || policy.daily_limit < 1)
    throw new Error('email_quota_unconfigured');
  return Object.freeze({client_id:policy.client_id,template:request.template,
    recipient:request.recipient,idempotency_key:request.idempotency_key,daily_limit:policy.daily_limit});
}
// This projection deliberately excludes recipients, message bodies, OTPs and credentials.
export function emailAudit(event) {
  if (!event || typeof event.client_id !== 'string' || !/^[a-z0-9_-]{1,80}$/.test(event.client_id) ||
      !['accepted','delivered','failed','quota_rejected','policy_rejected'].includes(event.status) ||
      typeof event.event_id !== 'string' || !/^[a-f0-9-]{36}$/.test(event.event_id))
    throw new Error('email_invalid_audit');
  return {client_id:event.client_id,event_id:event.event_id,status:event.status};
}
