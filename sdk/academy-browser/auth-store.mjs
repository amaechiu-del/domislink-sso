import {boundedJson} from './bounded-json.mjs';
// Server-side primitives; never expose transaction or token records to the browser.
const digest=async value=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(value))),x=>x.toString(16).padStart(2,'0')).join('');
const valid=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{43}$/.test(x);
export async function saveTransaction(db,tx,browser,now=Date.now()){
 if(!valid(browser)||!valid(tx.state)||!valid(tx.verifier)||!valid(tx.nonce)||tx.expiresAt<=now||tx.expiresAt>now+300000)throw Error('transaction');
 await db.prepare('INSERT INTO auth_transactions(state_hash,browser_hash,payload,expires_at) VALUES(?,?,?,?)').bind(await digest(tx.state),await digest(browser),JSON.stringify(tx),tx.expiresAt).run();
}
export async function takeTransaction(db,state,browser,now=Date.now()){
 if(!valid(state)||!valid(browser))return null;
 const row=await db.prepare('DELETE FROM auth_transactions WHERE state_hash=? AND browser_hash=? AND expires_at>? RETURNING payload').bind(await digest(state),await digest(browser),now).first();
 return row?JSON.parse(row.payload):null;
}
export async function purgeTransactions(db,now=Date.now()){
 return db.prepare('DELETE FROM auth_transactions WHERE expires_at<=?').bind(now).run();
}
export async function exchangeCode(config,callback,fetcher=fetch){
 const issuer=new URL(config.issuer), endpoint=new URL(config.tokenEndpoint);
 if(issuer.protocol!=='https:'||endpoint.origin!==issuer.origin||endpoint.username||endpoint.password||endpoint.hash||endpoint.search||!config.clientId||callback.redirectUri!==config.redirectUri||!valid(callback.verifier)||typeof callback.code!=='string'||!callback.code||callback.code.length>4096)throw Error('configuration');
 const body=new URLSearchParams({grant_type:'authorization_code',client_id:config.clientId,code:callback.code,redirect_uri:callback.redirectUri,code_verifier:callback.verifier});
 const response=await fetcher(endpoint.href,{method:'POST',redirect:'error',signal:AbortSignal.timeout(5000),headers:{'Content-Type':'application/x-www-form-urlencoded','Accept':'application/json'},body});
 if(!response.ok)throw Error('exchange');
 if(response.redirected||(response.url&&response.url!==endpoint.href))throw Error('exchange');
 const tokens=await boundedJson(response,65536);
 if(typeof tokens.access_token!=='string'||!tokens.access_token||typeof tokens.id_token!=='string'||!tokens.id_token||String(tokens.token_type).toLowerCase()!=='bearer')throw Error('tokens');
 // Unverified tokens: caller MUST validate ID token nonce/signature and access token before creating a session.
 return {accessToken:tokens.access_token,idToken:tokens.id_token,...(tokens.expires_in!==undefined?{expiresIn:tokens.expires_in}:{})};
}
