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
