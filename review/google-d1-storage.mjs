// Review-only D1 adapter. The live Worker does not import or enable it.
const exact=/^[A-Za-z0-9_-]{43}$/;
const subject=/^[A-Za-z0-9_-]{1,255}$/;
const client=/^[-A-Za-z0-9_]{10,120}\.apps\.googleusercontent\.com$/;
const callbacks=new Set(['https://sso.domislink.com/auth/google/callback','https://sso-staging.domislink.com/auth/google/callback']);
const denied=()=>new Error('Google identity storage unavailable.');
const returnPath=value=>typeof value==='string'&&value.length<=4096&&(value==='/account'||(value.startsWith('/oauth/authorize?')&&!value.includes('#')&&!/[\r\n]/.test(value)));
export function reviewGoogleStorage(DB,{enabled=false,clock=Date.now}={}){
 if(enabled!==true||!DB||typeof DB.prepare!=='function')throw denied();
 const tx={
  async create(row){
   const now=clock();
   if(!row||![row.stateHash,row.browserHash,row.nonce,row.verifier].every(x=>typeof x==='string'&&exact.test(x))||!client.test(row.clientId||'')||!callbacks.has(row.redirectUri)||!Number.isSafeInteger(row.expiresAt)||row.expiresAt<=now||row.expiresAt>now+300000||!returnPath(row.returnPath))throw denied();
   // Expiry sweep never touches account data. The global cap is inside the insert statement.
   const cleanup=await DB.prepare('DELETE FROM sso_google_oidc_transactions WHERE expires_at<=?').bind(now).run();
   if(cleanup?.success!==true)throw denied();
   const r=await DB.prepare('INSERT INTO sso_google_oidc_transactions(state_hash,browser_hash,nonce,verifier,client_id,redirect_uri,expires_at,return_path) SELECT ?,?,?,?,?,?,?,? WHERE (SELECT COUNT(*) FROM sso_google_oidc_transactions)<1000 ON CONFLICT(state_hash) DO NOTHING').bind(row.stateHash,row.browserHash,row.nonce,row.verifier,row.clientId,row.redirectUri,row.expiresAt,row.returnPath).run();
   return r?.success===true&&r.meta?.changes===1;
  },
  async consume(stateHash,browserHash,now){
   if(typeof stateHash!=='string'||!exact.test(stateHash)||typeof browserHash!=='string'||!exact.test(browserHash)||!Number.isSafeInteger(now))throw denied();
   const effectiveNow=Math.max(now,clock());
   // The atomic DELETE RETURNING is the only operation that returns a transaction.
   // Failed browser matches or expiry never disclose a row and cannot consume a real one.
   return await DB.prepare('DELETE FROM sso_google_oidc_transactions WHERE state_hash=? AND browser_hash=? AND expires_at>? RETURNING nonce,verifier,client_id AS clientId,redirect_uri AS redirectUri,expires_at AS expiresAt,return_path AS returnPath').bind(stateHash,browserHash,effectiveNow).first()??null;
  }
 };
 const repository={
  async lookup(issuer,id){
   if(issuer!=='https://accounts.google.com'||typeof id!=='string'||!subject.test(id))throw denied();
   return await DB.prepare('SELECT m.user_id AS userId,m.status,u.status AS userStatus FROM sso_google_subjects m JOIN users u ON u.id=m.user_id WHERE m.issuer=? AND m.subject=?').bind(issuer,id).first()??null;
  },
  async emailExists(email){
   if(typeof email!=='string'||email.length>254||!email.includes('@'))throw denied();
   return !!await DB.prepare('SELECT 1 AS present FROM users WHERE lower(email)=lower(?) LIMIT 1').bind(email).first();
  }
 };
 return Object.freeze({tx:Object.freeze(tx),repository:Object.freeze(repository)});
}
