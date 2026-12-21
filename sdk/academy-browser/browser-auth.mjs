// Browser-flow primitives. Keep transaction storage and token exchange server-side.
const b64=bytes=>btoa(String.fromCharCode(...bytes)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const random=()=>b64(crypto.getRandomValues(new Uint8Array(32)));
export async function beginLogin(config,now=Date.now()){
 const issuer=new URL(config.issuer), endpoint=new URL(config.authorizationEndpoint), callback=new URL(config.redirectUri);
 if(issuer.protocol!=='https:'||endpoint.origin!==issuer.origin||endpoint.username||endpoint.password||endpoint.hash||callback.protocol!=='https:'||callback.username||callback.password||callback.hash||callback.search||!config.clientId)throw Error('configuration');
 const verifier=random(),state=random(),nonce=random();
 const challenge=b64(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(verifier))));
 endpoint.search=new URLSearchParams({response_type:'code',client_id:config.clientId,redirect_uri:callback.href,scope:'openid',state,nonce,code_challenge:challenge,code_challenge_method:'S256'}).toString();
 return {url:endpoint.href,transaction:{state,nonce,verifier,redirectUri:callback.href,issuer:config.issuer,clientId:config.clientId,expiresAt:now+300000}};
}
// takeTransaction must atomically consume a transaction bound to the initiating browser.
export async function consumeCallback(url,config,takeTransaction,now=Date.now()){
 const u=new URL(url), expected=new URL(config.redirectUri);
 if(u.origin!==expected.origin||u.pathname!==expected.pathname||u.hash||u.searchParams.has('error'))throw Error('callback');
 for(const key of ['state','code'])if(u.searchParams.getAll(key).length!==1||!u.searchParams.get(key)||u.searchParams.get(key).length>4096)throw Error('callback');
 const state=u.searchParams.get('state');if(!/^[A-Za-z0-9_-]{43}$/.test(state))throw Error('state');
 const tx=await takeTransaction(state);
 if(!tx||tx.state!==state||tx.expiresAt<=now||tx.redirectUri!==expected.href||tx.issuer!==config.issuer||tx.clientId!==config.clientId)throw Error('transaction');
 if(config.mode!==tx.mode)throw Error('transaction mode');
 return {code:u.searchParams.get('code'),verifier:tx.verifier,nonce:tx.nonce,redirectUri:tx.redirectUri,...(tx.mode?{mode:tx.mode,tenant:tx.tenant}:{})};
}
