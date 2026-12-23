// Internal functions only. Caller must enforce administrator authorization.
export async function emailHealth(db,day){
 if(typeof day!=='string'||!/^\d{4}-\d{2}-\d{2}$/.test(day))throw Error('invalid_day');
 const result=await db.prepare('SELECT client_id,day_utc,status,request_count FROM central_email_health WHERE day_utc=? ORDER BY client_id,status LIMIT 1001').bind(day).all();
 return {day,truncated:result.results.length>1000,rows:result.results.slice(0,1000).map(({client_id,status,request_count})=>({client_id,status,request_count}))};
}
// Read-only review: never resend or infer provider acceptance from age.
export async function interruptedEmailReview(db){
 const result=await db.prepare("SELECT event_id,client_id,submitting_at FROM central_email_interrupted WHERE submitting_at<=datetime('now','-15 minutes') ORDER BY submitting_at,event_id LIMIT 101").all();
 return {truncated:result.results.length>100,items:result.results.slice(0,100).map(({event_id,client_id,submitting_at})=>({event_id,client_id,submitting_at,action:'manual_provider_review'}))};
}
