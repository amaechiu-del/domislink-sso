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
