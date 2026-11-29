import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {getPlatformProxy} from 'wrangler';
import {rotateFamily,revokePersistedFamily} from './token-family-persistence.mjs';
test('local D1 family rotation race, rollback and revocation',async()=>{
 const p=await getPlatformProxy({configPath:'experimental/wrangler.family-test.jsonc',persist:false,remoteBindings:false,envFiles:[]});
 try{
 const db=p.env.DB;
 for(const q of readFileSync(new URL('./token-family-schema.sql',import.meta.url),'utf8').split(';').filter(s=>s.trim()))await db.prepare(q).run();
 await db.prepare("INSERT INTO experimental_token_families(id,client_id,subject) VALUES('f','c','s')").run();
 await db.prepare("INSERT INTO experimental_family_tokens(token_hash,family_id,generation) VALUES('old','f',0)").run();
 const a={familyId:'f',clientId:'c',subject:'s',generation:0,oldHash:'old',newHash:'new',now:'2026-11-29'};
 await db.prepare("CREATE TRIGGER fail_token BEFORE INSERT ON experimental_family_tokens BEGIN SELECT RAISE(ABORT,'fixture'); END").run();
 await assert.rejects(()=>rotateFamily(db,a));
 assert.equal((await db.prepare("SELECT generation FROM experimental_token_families").first()).generation,0);
 assert.equal((await db.prepare("SELECT revoked_at FROM experimental_family_tokens").first()).revoked_at,null);
 await db.prepare('DROP TRIGGER fail_token').run();
 const outcomes=await Promise.all([rotateFamily(db,a),rotateFamily(db,{...a,newHash:'other'})]);
 assert.equal(outcomes.filter(Boolean).length,1);
 assert.equal(await revokePersistedFamily(db,{...a,clientId:'wrong'}),false);
 assert.equal(await revokePersistedFamily(db,a),true);
 assert.equal((await db.prepare("SELECT count(*) n FROM experimental_family_tokens WHERE revoked_at IS NULL").first()).n,0);
 assert.equal(await rotateFamily(db,{...a,generation:1,oldHash:outcomes[0]?'new':'other',newHash:'next'}),false);
 }finally{await p.dispose();}
});

test('local D1 rejects wrong subject, duplicate hash and replay; revocation wins final state',async()=>{
 const p=await getPlatformProxy({configPath:'experimental/wrangler.family-test.jsonc',persist:false,remoteBindings:false,envFiles:[]});
 try{
 const db=p.env.DB;
 for(const q of readFileSync(new URL('./token-family-schema.sql',import.meta.url),'utf8').split(';').filter(s=>s.trim()))await db.prepare(q).run();
 await db.prepare("INSERT INTO experimental_token_families(id,client_id,subject) VALUES('f','c','s'),('other','c','other')").run();
 await db.prepare("INSERT INTO experimental_family_tokens(token_hash,family_id,generation) VALUES('old','f',0),('duplicate','other',0)").run();
 const a={familyId:'f',clientId:'c',subject:'s',generation:0,oldHash:'old',newHash:'new',now:'2026-11-29'};
 assert.equal(await rotateFamily(db,{...a,subject:'wrong'}),false);
 assert.equal(await revokePersistedFamily(db,{...a,subject:'wrong'}),false);
 await assert.rejects(()=>rotateFamily(db,{...a,newHash:'duplicate'}));
 assert.equal((await db.prepare("SELECT generation FROM experimental_token_families WHERE id='f'").first()).generation,0);
 assert.equal((await db.prepare("SELECT revoked_at FROM experimental_family_tokens WHERE token_hash='old'").first()).revoked_at,null);
 const [rotated,revoked]=await Promise.all([rotateFamily(db,a),revokePersistedFamily(db,a)]);
 assert.equal(revoked,true);
 assert.equal(await rotateFamily(db,a),false);
 assert.equal((await db.prepare("SELECT count(*) n FROM experimental_family_tokens WHERE family_id='f' AND revoked_at IS NULL").first()).n,0);
 assert.equal((await db.prepare("SELECT count(*) n FROM experimental_family_tokens WHERE family_id='other' AND revoked_at IS NULL").first()).n,1);
 if(rotated)assert.equal(await rotateFamily(db,{...a,generation:1,oldHash:'new',newHash:'next'}),false);
 }finally{await p.dispose();}
});

import {familyGateway} from './gateway-family-adapter.mjs';
test('isolated gateway adapter hashes issuance, scopes rotation and revokes descendants',async()=>{
 const p=await getPlatformProxy({configPath:'experimental/wrangler.family-test.jsonc',persist:false,remoteBindings:false,envFiles:[]});
 try{
 const DB=p.env.DB;for(const q of readFileSync(new URL('./token-family-schema.sql',import.meta.url),'utf8').split(';').filter(s=>s.trim()))await DB.prepare(q).run();
 const env={DB,DEPLOYMENT_ENV:'local-family-experiment'},identity={clientId:'c',subject:'s'},old='a'.repeat(40),next='b'.repeat(40);
 assert.throws(()=>familyGateway({...env,DEPLOYMENT_ENV:'production'},identity));
 const g=familyGateway(env,identity);await g.issue('f',old);
 assert.match((await DB.prepare('SELECT token_hash FROM experimental_family_tokens').first()).token_hash,/^[a-f0-9]{64}$/);
 assert.equal(await familyGateway(env,{...identity,subject:'wrong'}).rotate('f',0,old,next),false);
 assert.equal(await g.rotate('f',0,old,next),true);assert.equal(await g.rotate('f',0,old,'c'.repeat(40)),false);
 assert.equal(await g.revoke('f'),true);assert.equal(await g.rotate('f',1,next,'d'.repeat(40)),false);
 }finally{await p.dispose();}
});

import {isolatedOAuth} from './family-oauth.mjs';
test('local OAuth replay invalidates all opaque access descendants',async()=>{
 const p=await getPlatformProxy({configPath:'experimental/wrangler.family-test.jsonc',persist:false,remoteBindings:false,envFiles:[]});try{
 const DB=p.env.DB;for(const file of ['token-family-schema.sql','family-oauth-schema.sql'])for(const q of readFileSync(new URL(file,import.meta.url),'utf8').split(';').filter(s=>s.trim()))await DB.prepare(q).run();
 const env={DB,DEPLOYMENT_ENV:'local-family-experiment'},secret='s'.repeat(40),v='v'.repeat(43),redirect='https://local.test/callback';
 await DB.prepare('INSERT INTO experimental_clients VALUES(?,?,?,1)').bind('c',await hexHash(secret),'s').run();
 await DB.prepare('INSERT INTO experimental_codes VALUES(?,?,?,?,?,?)').bind(await hexHash('code'),'c','s',await challenge(v),redirect,new Date(Date.now()+60000).toISOString()).run();
 const handler=isolatedOAuth(env,localAuthenticator(env));
 const call=(path,body,auth='Basic '+btoa('c:'+secret))=>handler(new Request('https://local.test/oauth/'+path,{method:'POST',headers:{authorization:auth},body:new URLSearchParams(body)}));
 assert.equal((await call('token',{grant_type:'authorization_code'},'bad')).status,401);
 const a=await (await call('token',{grant_type:'authorization_code',code:'code',code_verifier:v,redirect_uri:redirect})).json();
 const resource=new Request('https://local.test/v1/services',{headers:{authorization:'Bearer '+a.access_token}});
 const introspect=async token=>{const response=await call('introspect',{token});if(!response.ok)throw Error('Introspection denied');return response.json()};
 assert.equal(await requireRegistryRead(resource,introspect),true);
 assert.equal(await requireRegistryRead(new Request(resource,{method:'POST'}),introspect),false);
 assert.equal(await requireRegistryRead(new Request('https://local.test/v1/services',{headers:{authorization:'Bearer '+'0'.repeat(64)}}),introspect),false);
 const race=await Promise.all([call('token',{grant_type:'refresh_token',refresh_token:a.refresh_token}),call('token',{grant_type:'refresh_token',refresh_token:a.refresh_token})]);
 assert.equal(race.filter(x=>x.status===200).length,1);const b=await race.find(x=>x.status===200).json();
 assert.equal((await (await call('introspect',{token:b.access_token})).json()).active,false);
 assert.equal((await call('token',{grant_type:'refresh_token',refresh_token:a.refresh_token})).status,400);
 assert.equal(await requireRegistryRead(resource,introspect),false);
 for(const t of [a.access_token,b.access_token])assert.equal((await (await call('introspect',{token:t})).json()).active,false);
 }finally{await p.dispose()}
});

import {localAuthenticator,hexHash,challenge} from './family-auth.mjs';
test('confidential client PKCE code race, wrong client and expiry',async()=>{
 const p=await getPlatformProxy({configPath:'experimental/wrangler.family-test.jsonc',persist:false,remoteBindings:false,envFiles:[]});try{
 const DB=p.env.DB;for(const file of ['token-family-schema.sql','family-oauth-schema.sql'])for(const q of readFileSync(new URL(file,import.meta.url),'utf8').split(';').filter(s=>s.trim()))await DB.prepare(q).run();
 const env={DB,DEPLOYMENT_ENV:'local-family-experiment'},secret='s'.repeat(40),v='v'.repeat(43),redirect='https://local.test/callback';
 for(const id of ['c','other'])await DB.prepare('INSERT INTO experimental_clients VALUES(?,?,?,1)').bind(id,await hexHash(secret),'subject').run();
 await DB.prepare('INSERT INTO experimental_codes VALUES(?,?,?,?,?,?)').bind(await hexHash('code'),'c','subject',await challenge(v),redirect,new Date(Date.now()+60000).toISOString()).run();
 const handler=isolatedOAuth(env,localAuthenticator(env));const call=(path,body,id='c',pw=secret)=>handler(new Request('https://local.test/oauth/'+path,{method:'POST',headers:{authorization:'Basic '+btoa(id+':'+pw)},body:new URLSearchParams(body)}));
 const grant={grant_type:'authorization_code',code:'code',code_verifier:v,redirect_uri:redirect};assert.equal((await call('token',grant,'c','bad')).status,401);assert.equal((await call('token',{...grant,code_verifier:'x'.repeat(43)})).status,400);assert.equal((await call('token',grant,'other')).status,400);
 await DB.prepare("CREATE TRIGGER fail_issue BEFORE INSERT ON experimental_access_tokens BEGIN SELECT RAISE(ABORT,'fixture'); END").run();
 await assert.rejects(()=>call('token',grant));assert.equal((await DB.prepare('SELECT count(*) n FROM experimental_codes').first()).n,1);
 await DB.prepare('DROP TRIGGER fail_issue').run();
 const rs=await Promise.all([call('token',grant),call('token',grant)]);assert.equal(rs.filter(x=>x.status===200).length,1);const a=await rs.find(x=>x.status===200).json();
 assert.equal((await (await call('introspect',{token:a.access_token},'other')).json()).active,false);
 assert.equal((await call('token',{grant_type:'refresh_token',refresh_token:a.refresh_token,scope:'services:write'})).status,400);
 const wrong=isolatedOAuth(env,async()=>({clientId:'c',subject:'wrong'}));
 assert.equal((await wrong(new Request('https://local.test/oauth/token',{method:'POST',body:new URLSearchParams({grant_type:'refresh_token',refresh_token:a.refresh_token})}))).status,400);
 const race=await Promise.all([call('token',{grant_type:'refresh_token',refresh_token:a.refresh_token}),call('revoke',{token:a.refresh_token})]);
 assert.equal(race[1].status,200);assert.equal((await (await call('introspect',{token:a.access_token})).json()).active,false);
 if(race[0].status===200){const successor=await race[0].json();assert.equal((await (await call('introspect',{token:successor.access_token})).json()).active,false);}
 await DB.prepare("UPDATE experimental_family_tokens SET expires_at='2000-01-01'").run();assert.equal((await call('token',{grant_type:'refresh_token',refresh_token:a.refresh_token})).status,400);assert.equal((await (await call('introspect',{token:a.access_token})).json()).active,false);
 }finally{await p.dispose()}
});

import {requireRegistryRead} from './resource-guard.mjs';
