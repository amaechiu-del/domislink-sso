// Internal adapter: invoke only after authorization and durable quota reservation.
export async function submitEmail(env, message, fetcher = (url, options) => fetch(url, options)) {
  const key = env.RESEND_API_KEY;
  if (typeof key !== 'string' || !/^re_[A-Za-z0-9_-]+$/.test(key))
    throw new Error('email_provider_unconfigured');
  if (!message || typeof message.recipient !== 'string' ||
      !/^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(message.recipient) ||
      typeof message.subject !== 'string' || /[\r\n]/.test(message.subject) ||
      message.subject.length > 200 || typeof message.text !== 'string' ||
      message.text.length > 20000 || typeof message.event_id !== 'string' ||
      !/^[a-f0-9-]{36}$/.test(message.event_id))
    throw new Error('email_invalid_message');
  try {
    const response = await fetcher('https://api.resend.com/emails', {
      method:'POST', redirect:'manual', signal:AbortSignal.timeout(15000),
      headers:{Authorization:'Bearer '+key,'Content-Type':'application/json',
        'Idempotency-Key':'domislink-email/'+message.event_id},
      body:JSON.stringify({from:'DomisLink <no-reply@domislink.com>',
        to:[message.recipient],subject:message.subject,text:message.text,
        tags:[{name:'domislink_event_id',value:message.event_id}]})
    });
    if (!response.ok) return {status:'uncertain',http_status:response.status};
    const body = await response.json();
    if (typeof body?.id !== 'string' || !/^[a-f0-9-]{36}$/.test(body.id))
      return {status:'uncertain'};
    return {status:'accepted',provider_id:body.id};
  } catch {
    return {status:'uncertain'};
  }
}
