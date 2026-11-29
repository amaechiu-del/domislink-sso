// Local resource server policy; introspect must be a trusted authenticated transport.
export async function requireRegistryRead(request,introspect){
 if(request.method!=='GET'||new URL(request.url).pathname!=='/v1/services')return false;
 const m=/^Bearer ([a-f0-9]{64})$/.exec(request.headers.get('authorization')||'');if(!m)return false;
 try{const r=await introspect(m[1]);return r?.active===true&&r.aud==='urn:domislink:registry:local'&&r.scope==='services:read';}catch{return false;}
}
