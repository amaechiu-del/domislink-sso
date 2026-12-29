// Enable only after verifying direct Cloudflare ingress and excluding untrusted Worker subrequests.
export function serviceNetworkIdentity(request,{directIngressVerified=false}={}){
 if(directIngressVerified!==true||request.cf==null||request.headers.has('cf-worker'))return null;
 const ip=request.headers.get('cf-connecting-ip');
 if(typeof ip!=='string'||ip.length>45||ip.includes(',')||ip.includes('%'))return null;
 if(/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)){
 const parts=ip.split('.');
 if(parts.some(p=>Number(p)>255||String(Number(p))!==p))return null;
 return parts.join('.');
 }
 if(!/^[0-9a-fA-F:]+$/.test(ip)||!ip.includes(':'))return null;
 try{
 const host=new URL('https://['+ip+']/').hostname;
 if(!host.startsWith('[')||!host.endsWith(']'))return null;
 return host.slice(1,-1).toLowerCase();
 }catch{return null;}
}
