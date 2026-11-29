import {loadIdentityEmailPolicy} from './email-identity-policy.mjs';
import {reserveAndSubmit} from './email-reservation.mjs';
import {renderIdentityEmail} from './email-otp-template.mjs';
// Internal trusted identity workflow only; challengeId must be generated and persisted by issuer.
export async function deliverIdentityChallenge(env,{purpose,recipient,code,challengeId},fetcher=fetch){
 if(env.CENTRAL_IDENTITY_EMAIL_ENABLED!=='true')throw Error('central_identity_email_disabled');
 if(!['verification','recovery'].includes(purpose))throw Error('invalid_identity_purpose');
 if(typeof challengeId!=='string'||!/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(challengeId))throw Error('invalid_challenge_id');
 const policy=loadIdentityEmailPolicy(env);
 const template='identity_'+purpose;
 const message=renderIdentityEmail(template,code);
 return reserveAndSubmit(env,{token_use:'service',client_id:'domislink-sso',scope:'email:send'},{template,recipient,idempotency_key:purpose+'_'+challengeId},policy,()=>message,fetcher);
}
