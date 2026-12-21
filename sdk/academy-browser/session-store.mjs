// App-private session storage contract previously exercised in Aviation Academy.
// Never persist raw browser session handles or provider tokens. No schema changes.
const hash=async value=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(value))),b=>b.toString(16).padStart(2,'0')).join('');
export const validSessionHandle=value=>typeof value==='string'&&/^[A-Za-z0-9_-]{43}$/.test(value);
const identityPart=value=>typeof value==='string'&&value.length>0&&value.length<=256&&value.trim()===value&&!/[\u0000-\u001f\u007f]/.test(value);
const random=()=>btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
export async function persistSession(db,principal,expiresAt,now=Math.floor(Date.now()/1000)){
 if(!identityPart(principal?.tenant)||!identityPart(principal?.subject)||!Number.isSafeInteger(now)||!Number.isSafeInteger(expiresAt)||expiresAt<=now||expiresAt>now+900)throw Error('session configuration');
 const token=random();
 const result=await db.prepare('INSERT INTO academic_sessions(token_hash,tenant,subject,expires_at) VALUES(?,?,?,?)').bind(await hash(token),principal.tenant,principal.subject,expiresAt).run();
 if(result?.success===false||result?.meta?.changes===0||result?.changes===0)throw Error('session write failed');
 return {token,expiresAt};
}
export async function readSession(db,token,now=Math.floor(Date.now()/1000)){
 if(!validSessionHandle(token)||!Number.isSafeInteger(now))return null;
 const row=await db.prepare('SELECT tenant,subject FROM academic_sessions WHERE token_hash=? AND expires_at>?').bind(await hash(token),now).first();
 return identityPart(row?.tenant)&&identityPart(row?.subject)?{tenant:row.tenant,subject:row.subject}:null;
}
export async function revokeSession(db,token){
 if(validSessionHandle(token)){const result=await db.prepare('DELETE FROM academic_sessions WHERE token_hash=?').bind(await hash(token)).run();if(result?.success===false)throw Error('session revocation failed');}
}
// Read-only schema shape check. No users, tokens, or row contents are read.
// Actual isolated binding ownership and a successful replay test are separate gates.
export async function inspectBrowserStorage(db){
 const checks={transactions:false,sessions:false};
 for(const [key,sql,columns,pk] of [
  ['transactions','PRAGMA table_info(auth_transactions)',['state_hash','browser_hash','payload','expires_at'],'state_hash'],
  ['sessions','PRAGMA table_info(academic_sessions)',['token_hash','tenant','subject','expires_at'],'token_hash']
 ]){
  try{
   const result=await db.prepare(sql).all(),rows=result.results;
   checks[key]=result.success===true&&Array.isArray(rows)&&rows.length===columns.length&&columns.every(name=>rows.some(row=>row.name===name&&row.pk===(name===pk?1:0)));
  }catch{}
 }
 return checks;
}
