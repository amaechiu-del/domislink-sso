const decodePem=(pem,label)=>{
 if(typeof pem!=='string'||pem.length>12000)throw Error('invalid key');
 const match=pem.trim().match(new RegExp('^-----BEGIN '+label+'-----\\s+([A-Za-z0-9+/=\\s]+)-----END '+label+'-----$'));
 if(!match)throw Error('invalid key');
 return Uint8Array.from(atob(match[1].replace(/\s/g,'')),c=>c.charCodeAt(0));
};
const algorithm={name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'};
export async function servicePublicKeys(env){
 const kid=env.SERVICE_KEY_ID;
 if(!/^service-[A-Za-z0-9_-]{1,64}$/.test(kid??'')||kid===env.OIDC_KEY_ID)throw Error('invalid kid');
 const service=await crypto.subtle.importKey('spki',decodePem(env.SERVICE_PUBLIC_KEY_PEM,'PUBLIC KEY'),algorithm,true,['verify']);
 const user=await crypto.subtle.importKey('spki',decodePem(env.OIDC_PUBLIC_KEY_PEM,'PUBLIC KEY'),algorithm,true,['verify']);
 const a=await crypto.subtle.exportKey('jwk',service),b=await crypto.subtle.exportKey('jwk',user);
 if(service.algorithm.modulusLength<2048||a.n===b.n)throw Error('invalid service key separation');
 const privateKey=await crypto.subtle.importKey('pkcs8',decodePem(env.SERVICE_PRIVATE_KEY_PEM,'PRIVATE KEY'),algorithm,false,['sign']);
 const challenge=crypto.getRandomValues(new Uint8Array(32));
 const signature=await crypto.subtle.sign(algorithm.name,privateKey,challenge);
 if(!await crypto.subtle.verify(algorithm.name,service,signature,challenge))throw Error('service key mismatch');
 return {keys:[{kty:'RSA',n:a.n,e:a.e,kid,alg:'RS256',use:'sig'}]};
}
export async function serviceJwksRoute(request,env){
 const url=new URL(request.url);
 if(url.pathname!=='/oauth/service-jwks')return null;
 const reply=(body,status)=>new Response(JSON.stringify(body),{status,headers:{'Content-Type':'application/json','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'}});
 if(request.method!=='GET')return reply({error:'method_not_allowed'},405);
 if(env.SERVICE_AUTH_ENABLED!=='true'||url.origin!=='https://sso.domislink.com')return reply({error:'temporarily_unavailable'},503);
 try{return reply(await servicePublicKeys(env),200);}catch{return reply({error:'temporarily_unavailable'},503);}
}
