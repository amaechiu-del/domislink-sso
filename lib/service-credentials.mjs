const encoder=new TextEncoder();
const hex=bytes=>Array.from(bytes,b=>b.toString(16).padStart(2,'0')).join('');
const validId=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{1,128}$/.test(v);
async function digest({clientId,credentialId,secret,pepper}){
 if(!validId(clientId)||!validId(credentialId)||typeof secret!=='string'||!/^[a-f0-9]{64}$/.test(secret)||typeof pepper!=='string'||!/^[a-f0-9]{64}$/.test(pepper))throw Error('invalid credential input');
 const key=await crypto.subtle.importKey('raw',encoder.encode(pepper),{name:'HMAC',hash:'SHA-256'},false,['sign','verify']);
 const data=encoder.encode(JSON.stringify([clientId,credentialId,secret]));
 return {key,data};
}
export async function generateServiceCredential({clientId,pepper,now=Date.now(),ttlMs=30*86400000}={}){
 if(!Number.isSafeInteger(now)||now<0||!Number.isSafeInteger(ttlMs)||ttlMs<=0||ttlMs>90*86400000||!Number.isSafeInteger(now+ttlMs))throw Error('invalid lifetime');
 const credentialId=hex(crypto.getRandomValues(new Uint8Array(16)));
 const secret=hex(crypto.getRandomValues(new Uint8Array(32)));
 const {key,data}=await digest({clientId,credentialId,secret,pepper});
 const secretDigest=hex(new Uint8Array(await crypto.subtle.sign('HMAC',key,data)));
 return {secret,record:{clientId,credentialId,secretDigest,createdAt:now,expiresAt:now+ttlMs,revokedAt:null}};
}
export async function verifyServiceCredential({client,record,secret,pepper,now=Date.now()}={}){
 try{
 if(client?.enabled!==true||record?.clientId!==client.clientId||record.revokedAt!==null||!Number.isSafeInteger(now)||!Number.isSafeInteger(record.createdAt)||!Number.isSafeInteger(record.expiresAt)||now<record.createdAt||now>=record.expiresAt||!/^[a-f0-9]{64}$/.test(record.secretDigest))return false;
 const {key,data}=await digest({clientId:record.clientId,credentialId:record.credentialId,secret,pepper});
 return await crypto.subtle.verify('HMAC',key,Uint8Array.from(record.secretDigest.match(/../g),v=>parseInt(v,16)),data);
 }catch{return false;}
}
