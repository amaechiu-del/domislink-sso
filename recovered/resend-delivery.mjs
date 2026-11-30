// Internal adapter: invoke only after authorization and durable quota reservation.
export async function submitEmail(env, message, fetcher = fetch) {
  const key = typeof env.RESEND_API_KEY === 'string' && env.RESEND_API_KEY.trim();
  const from = (env.RESEND_FROM_EMAIL || env.EMAIL_FROM || 'DomisLink <no-reply@domislink.com>').trim();
  if (typeof key !== 'string' || !/^re_[A-Za-z0-9_-]+$/.test(key))
    throw new Error('email_provider_unconfigured');
  if (!message || typeof message.recipient !== 'string' ||
      !/^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(message.recipient) ||
      typeof message.subject !== 'string' || /[\r\n]/.test(message.subject) ||
      message.subject.length > 200 || typeof message.text !== 'string' ||
      message.text.length > 20000 || typeof message.event_id !== 'string' ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(message.event_id) ||
      !from || /[\r\n]/.test(from))
    throw new Error('email_invalid_message');
  try {
    const response = await fetcher('https://api.resend.com/emails', {
      method:'POST', redirect:'manual', signal:AbortSignal.timeout(15000),
      headers:{Authorization:'Bearer '+key,'Content-Type':'application/json',
        'Idempotency-Key':'domislink-email/'+message.event_id},
      body:JSON.stringify({from, to:[message.recipient],subject:message.subject,text:message.text,
        tags:[{name:'domislink_event_id',value:message.event_id}]})
    });
    if (!response.ok) return {status:'uncertain',http_status:response.status};
    const body = await response.json();
    if (typeof body?.id !== 'string' || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(body.id))
      return {status:'uncertain'};
    return {status:'accepted',provider_id:body.id};
  } catch {
    return {status:'uncertain'};
  }
}
