import test from 'node:test';
import assert from 'node:assert/strict';
import {authorizeServiceScopes} from '../lib/service-permissions.mjs';
test('only exact approved scopes are granted',()=>{
 const args={client:{enabled:true,clientId:'social'},grants:[{clientId:'social',audience:'communications',scope:'email:preflight'}],audience:'communications',scopes:['email:preflight']};
 assert.deepEqual(authorizeServiceScopes(args),{audience:'communications',scopes:['email:preflight']});
 for(const patch of [{audience:'pay'},{scopes:['*']},{scopes:['email:preflight','email:send']},{client:{enabled:true,clientId:'other'}},{client:{enabled:false,clientId:'social'}}])assert.equal(authorizeServiceScopes({...args,...patch}),null);
});
