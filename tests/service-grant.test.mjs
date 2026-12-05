import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {generateKeyPairSync,createHash,verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import worker from '../recovered/index.js';
test('machine grant signs scoped tokens and rejects unauthorized credentials and excessive issuance',async()=>{
 const db=new DatabaseSync(':memory:');
 try{
 for(const name of ['0001_identity_users','0002_oidc_core','0003_identity_methods','0004_rate_limits','0010_service_principals'])db.exec(readFileSync(new URL('../migrations/'+name+'.sql',import.meta.url),'utf8'));
 const secret='a'.repeat(43);
 db.prepare('INSERT INTO sso_clients(client_id,client_name,redirect_uris,created_at) VALUES(?,?,?,?)').run('test-client','Test','[]',new Date().toISOString());
 db.prepare('INSERT INTO sso_service_principals VALUES(?,?,?,1)').run('test-client','service:test',createHash('sha256').update(secret).digest('hex'));
 db.exec("INSERT INTO sso_service_grants VALUES('test-client','pay','pay:lifecycle')");
 const {privateKey,publicKey}=generateKeyPairSync('rsa',{modulusLength:2048});
 const env={SERVICE_PRINCIPAL_TOKENS_ENABLED:'true',SSO_ISSUER:'https://sso.domislink.com',OIDC_PRIVATE_KEY_PEM:privateKey.export({type:'pkcs8',format:'pem'}),DB:{prepare(sql){return {bind(...args){return {async first(){return db.prepare(sql).get(...args)??null},async run(){return db.prepare(sql).run(...args)}}}}}}};
 const request=(overrides={})=>worker.fetch(new Request('https://sso.domislink.com/oauth/token',{method:'POST',body:new URLSearchParams({grant_type:'client_credentials',client_id:'test-client',client_secret:secret,audience:'pay',scope:'pay:lifecycle',...overrides})}),env);
 assert.equal((await request({client_secret:'b'.repeat(43)})).status,401);
 assert.equal((await request({scope:'admin'})).status,400);
 const res=await request();assert.equal(res.status,200);const body=await res.json();
 const [h,p,s]=body.access_token.split('.');
 assert.equal(verify('RSA-SHA256',Buffer.from(h+'.'+p),publicKey,Buffer.from(s,'base64url')),true);
 const tampered=Buffer.from(JSON.stringify({...JSON.parse(Buffer.from(p,'base64url')),scope:'admin'})).toString('base64url');
 assert.equal(verify('RSA-SHA256',Buffer.from(h+'.'+tampered),publicKey,Buffer.from(s,'base64url')),false);
 const claims=JSON.parse(Buffer.from(p,'base64url'));assert.equal(claims.exp-claims.iat,300);assert.equal(claims.aud,'pay');assert.equal(claims.sub,'service:test');assert.equal(claims.scope,'pay:lifecycle');assert.equal(body.refresh_token,undefined);
 for(let i=1;i<20;i++)assert.equal((await request()).status,200);
 assert.equal((await request()).status,429);
 assert.equal(db.prepare('SELECT count(*) AS n FROM sso_service_issuance').get().n,20);
 db.exec("UPDATE sso_service_principals SET enabled=0 WHERE client_id='test-client'");
 assert.equal((await request()).status,401);
 }finally{db.close();}
});
