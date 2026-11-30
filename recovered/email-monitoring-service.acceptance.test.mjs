import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {emailMonitoringService} from './email-monitoring-service.mjs';
const {publicKey,privateKey}=generateKeyPairSync('rsa',{modulusLength:2048});
const key={...publicKey.export({format:'jwk'}),kid:'acceptance'};
const db=new DatabaseSync(':memory:');
db.exec("CREATE TABLE central_email_health(client_id TEXT,day_utc TEXT,status TEXT,request_count INTEGER); CREATE TABLE central_email_requests(client_id TEXT,event_id TEXT,status TEXT); CREATE TABLE central_email_receipts(event_id TEXT,provider_id TEXT); CREATE TABLE central_email_webhook_events(provider_id TEXT,event_type TEXT); INSERT INTO central_email_health VALUES('church','2026-11-30','sent',2),('pay','2026-11-30','sent',9); INSERT INTO central_email_requests VALUES('church','11111111-1111-4111-8111-111111111111','sent');");
const env={CENTRAL_EMAIL_MONITORING_ENABLED:'true',EMAIL_MONITORING_TRUSTED_JWKS:JSON.stringify({keys:[key]}),DB:{prepare(sql){return {bind(...args){return {async all(){return {results:db.prepare(sql).all(...args)}},async first(){return db.prepare(sql).get(...args)??null}}}}}}};
function token(client,patch={}){const now=Math.floor(Date.now()/1000),enc=x=>Buffer.from(JSON.stringify(x)).toString('base64url');const body=enc({alg:'RS256',kid:key.kid})+'.'+enc({iss:'https://sso.domislink.com',aud:'domislink-email',sub:'service:'+client,client_id:client,scope:'email:monitor',token_use:'service',iat:now,exp:now+60,...patch});return body+'.'+sign('RSA-SHA256',Buffer.from(body),privateKey).toString('base64url')}
const health='/v1/email/health?day=2026-11-30',delivery='/v1/email/delivery?event_id=11111111-1111-4111-8111-111111111111';
function call(path,t,e=env,method='GET'){return emailMonitoringService(new Request('https://sso.domislink.com'+path,{method,headers:t?{Authorization:'Bearer '+t}:{}}),e)}
test('client health isolation',async()=>{for(const [client,count] of [['church',2],['pay',9]]){const r=await call(health,token(client));assert.equal(r.status,200);assert.equal((await r.json()).rows[0].request_count,count)}});
test('cross-client delivery denied',async()=>{assert.equal((await call(delivery,token('church'))).status,200);assert.equal((await call(delivery,token('pay'))).status,404)});
test('missing and wrong audience rejected',async()=>{assert.equal((await call(health)).status,401);assert.equal((await call(health,token('church',{aud:'pay'}))).status,401)});
test('query cannot override identity',async()=>assert.equal((await call(health+'&client_id=pay',token('church'))).status,400));
test('disabled and malformed configuration fail closed',async()=>{assert.equal((await call(health,token('church'),{...env,CENTRAL_EMAIL_MONITORING_ENABLED:'false'})).status,503);assert.equal((await call(health,token('church'),{...env,EMAIL_MONITORING_TRUSTED_JWKS:'bad'})).status,503)});
test('method and database failure',async()=>{assert.equal((await call(health,token('church'),env,'POST')).status,405);assert.equal((await call(health,token('church'),{...env,DB:{prepare(){throw Error('failure')}}})).status,503)});
