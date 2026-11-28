import test from 'node:test';import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {main} from '../scripts/staging-custody-cli.mjs';
test('operator CLI rejects missing approval and mismatched passphrases before remote operations',async()=>{
 const config=JSON.parse(await readFile(new URL('../wrangler.confidential-staging.example.jsonc',import.meta.url),'utf8'));
 const host=config.name+'.fixture.workers.dev';Object.assign(config.vars,{APP_ORIGIN:'https://'+host,SSO_ISSUER:'https://'+host,WEBAUTHN_RP_ID:host});config.d1_databases[0].database_id='12345678-1234-1234-1234-123456789abc';
 const env={DOMISLINK_FREE_TIER_CONFIRMED:'true',CLOUDFLARE_ACCOUNT_ID:'a'.repeat(32),CLOUDFLARE_API_TOKEN:'fixture'};
 let calls=0;const logs=[];const passwords=[Buffer.from('fixture-long-password-one'),Buffer.from('fixture-long-password-two')];
 const deps={read:async()=>JSON.stringify(config),locate:async p=>p,prompt:async()=>passwords.shift(),prepare:async()=>{calls++;throw Error('unexpected')},install:async()=>{calls++;throw Error('unexpected')},log:x=>logs.push(x)};
 assert.equal(await main(['install','config','backup','12345678-1234-1234-1234-123456789abc'],env,deps),2);
 assert.equal(await main(['prepare','config','backup'],env,deps),1);assert.equal(calls,0);assert.ok(!logs.join('').includes('fixture'));
});
