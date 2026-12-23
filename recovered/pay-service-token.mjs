export async function issuePayServiceToken(env,form,sign,now=Math.floor(Date.now()/1000)){
 const fail=(error,status)=>({status,body:{error}});
 if(env.PAY_SERVICE_TOKENS_ENABLED!=='true')return fail('unsupported_grant_type',400);
 for(const key of ['client_id','client_secret','scope','audience','grant_type'])if(form.getAll(key).length>1)return fail('invalid_request',400);
 const id=form.get('client_id'),secret=form.get('client_secret');
 if(form.get('scope')!=='pay:lifecycle'||form.get('audience')!=='domislink-pay')return fail('invalid_scope',400);
 if(id!=='domislink-ai-business'||env.PAY_SERVICE_CLIENT_ID!==id||typeof secret!=='string'||secret.length<32||secret.length>256||typeof env.PAY_SERVICE_CLIENT_SECRET!=='string'||env.PAY_SERVICE_CLIENT_SECRET.length<32)return fail('invalid_client',401);
 const hash=async v=>new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(v)));
 const a=await hash(secret),b=await hash(env.PAY_SERVICE_CLIENT_SECRET);let diff=0;
 for(let i=0;i<a.length;i++)diff|=a[i]^b[i];
 if(diff)return fail('invalid_client',401);
 const token=await sign({sub:'service:domislink-ai-business',client_id:id,aud:'domislink-pay',token_use:'service',scope:'pay:lifecycle',iat:now,nbf:now,exp:now+300,jti:crypto.randomUUID()});
 return {status:200,body:{access_token:token,token_type:'Bearer',expires_in:300,scope:'pay:lifecycle'}};
}
