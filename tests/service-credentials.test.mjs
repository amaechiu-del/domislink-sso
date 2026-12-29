import test from 'node:test';
import assert from 'node:assert/strict';
import {generateServiceCredential,verifyServiceCredential} from '../lib/service-credentials.mjs';
test('credential is scoped, expiring, revocable and not stored in plaintext',async()=>{
 const pepper='ab'.repeat(32),now=1000,client={clientId:'social',enabled:true};
 const {secret,record}=await generateServiceCredential({clientId:client.clientId,pepper,now,ttlMs:100});
 const args={client,record,secret,pepper,now};
 assert.notEqual(record.secretDigest,secret);assert.equal(Object.hasOwn(record,'secret'),false);
 assert.equal(await verifyServiceCredential(args),true);
 for(const patch of [{secret:'00'.repeat(32)},{pepper:'cd'.repeat(32)},{now:1100},{now:999},{client:{...client,enabled:false}},{client:{...client,clientId:'other'}},{record:{...record,revokedAt:1000}}])assert.equal(await verifyServiceCredential({...args,...patch}),false);
 const second=await generateServiceCredential({clientId:client.clientId,pepper,now});
 assert.notEqual(second.secret,secret);
});
