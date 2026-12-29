export function authorizeServiceScopes({client,grants,audience,scopes}={}){
 const valid=v=>typeof v==='string'&&/^[A-Za-z0-9:_-]{1,128}$/.test(v);
 if(client?.enabled!==true||!valid(client.clientId)||!valid(audience)||!Array.isArray(scopes)||scopes.length<1||scopes.length>20||!scopes.every(valid)||new Set(scopes).size!==scopes.length||!Array.isArray(grants))return null;
 if(!scopes.every(scope=>grants.some(g=>g.clientId===client.clientId&&g.audience===audience&&g.scope===scope)))return null;
 return {audience,scopes:[...scopes]};
}
