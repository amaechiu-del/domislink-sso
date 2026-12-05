// Identity must be verified by trusted upstream JWT middleware, never request JSON.
export async function clientEmailHealth(db,identity,day){
 if(identity?.token_use!=='service'||identity.aud!=='domislink-email'||identity.scope!=='email:monitor'||typeof identity.client_id!=='string'||!/^[a-z0-9_-]{1,80}$/.test(identity.client_id)||identity.sub!=='service:'+identity.client_id)throw Error('email_forbidden');
 if(typeof day!=='string'||!/^\d{4}-\d{2}-\d{2}$/.test(day)||!Number.isFinite(Date.parse(day))||new Date(day).toISOString().slice(0,10)!==day)throw Error('invalid_day');
 const result=await db.prepare('SELECT status,request_count FROM central_email_health WHERE client_id=? AND day_utc=? ORDER BY status LIMIT 5').bind(identity.client_id,day).all();
 return {day,rows:result.results.map(({status,request_count})=>({status,request_count}))};
}
