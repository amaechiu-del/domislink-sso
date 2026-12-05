const digest=async s=>new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(s)));
export const hexHash=async s=>Array.from(await digest(s),x=>x.toString(16).padStart(2,'0')).join('');
export const challenge=async s=>btoa(String.fromCharCode(...await digest(s))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
export function localAuthenticator(env){
 if(env.DEPLOYMENT_ENV!=='local-family-experiment')throw Error('Local only');
 return async request=>{
 const auth=request.headers.get('authorization');if(!auth?.startsWith('Basic '))return null;
 let pair;try{pair=atob(auth.slice(6))}catch{return null}
 const i=pair.indexOf(':');if(i<1)return null;
 const clientId=pair.slice(0,i),secret=pair.slice(i+1);if(secret.length<32)return null;
 const row=await env.DB.prepare('SELECT subject FROM experimental_clients WHERE id=? AND secret_hash=? AND enabled=1').bind(clientId,await hexHash(secret)).first();
 if(!row)return null;
 let f;try{f=await request.formData()}catch{return null}
 if(f.get('grant_type')!=='authorization_code')return {clientId,subject:row.subject};
 const code=f.get('code'),verifier=f.get('code_verifier'),redirect=f.get('redirect_uri');
 if(typeof code!=='string'||typeof verifier!=='string'||! /^[A-Za-z0-9._~-]{43,128}$/.test(verifier)||typeof redirect!=='string')return {clientId,subject:row.subject,codeConsumed:false};
 const consumed=await env.DB.prepare('SELECT code_hash FROM experimental_codes WHERE code_hash=? AND client_id=? AND subject=? AND challenge=? AND redirect_uri=? AND expires_at>? ').bind(await hexHash(code),clientId,row.subject,await challenge(verifier),redirect,new Date().toISOString()).first();
 return {clientId,subject:row.subject,codeConsumed:false,grant:consumed?{codeHash:await hexHash(code),challenge:await challenge(verifier),redirect}:null};
 };
}
