export function loadIdentityEmailPolicy(env){
 if(env.CENTRAL_IDENTITY_EMAIL_ENABLED!=='true')throw Error('central_identity_email_disabled');
 function limit(value,max){
  if(typeof value!=='string'||!/^[1-9][0-9]{0,5}$/.test(value)||Number(value)>max)throw Error('email_policy_unconfigured');
  return Number(value);
 }
 return Object.freeze({client_id:'domislink-sso',enabled:true,templates:Object.freeze(['identity_verification','identity_recovery']),daily_limit:limit(env.IDENTITY_EMAIL_DAILY_LIMIT,100000),recipient_limit:limit(env.IDENTITY_EMAIL_RECIPIENT_LIMIT,100)});
}
