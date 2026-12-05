import {issueOtp} from './otp.mjs';
import {deliverIdentityChallenge} from './email-identity-delivery.mjs';
import {loadIdentityEmailPolicy} from './email-identity-policy.mjs';
// Internal only: binding must come from an authorized identity workflow.
export async function issueAndDeliverOtp(env,binding,fetcher=fetch){
 loadIdentityEmailPolicy(env);
 const challenge=await issueOtp(env,binding);
 const result=await deliverIdentityChallenge(env,{purpose:binding.purpose,recipient:binding.recipient,code:challenge.code,challengeId:challenge.challenge_id},fetcher);
 return {challenge_id:challenge.challenge_id,expires_at:challenge.expires_at,delivery_status:result.status};
}
