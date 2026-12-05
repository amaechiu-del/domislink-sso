import {readEmailWebhookBody} from './email-http-body.mjs';
import {verifyEmailWebhook} from './email-webhook.mjs';
import {ingestEmailWebhook} from './email-webhook-ingestion.mjs';
export async function emailWebhookHttp(request,env){
 if(request.method!=='POST')return new Response(null,{status:405,headers:{Allow:'POST'}});
 if(!env.RESEND_WEBHOOK_SECRET||!env.DB)return new Response(null,{status:503});
 let body;
 try{body=await readEmailWebhookBody(request);await verifyEmailWebhook(request.headers,body,env.RESEND_WEBHOOK_SECRET);}catch{return new Response(null,{status:400});}
 try{await ingestEmailWebhook(env,request.headers,body);return new Response(null,{status:200});}
 catch(e){return new Response(null,{status:e.message==='webhook_replay_conflict'?409:503});}
}
