import test from 'node:test';
import assert from 'node:assert/strict';
import {serviceNetworkIdentity} from '../lib/service-network-identity.mjs';
test('network identity requires verified ingress and rejects malformed addresses',()=>{
 const req=(ip,extra={})=>({cf:{},headers:new Headers({'cf-connecting-ip':ip,...extra})});
 const opts={directIngressVerified:true};
 assert.equal(serviceNetworkIdentity(req('192.0.2.1'),opts),'192.0.2.1');
 assert.equal(serviceNetworkIdentity(req('2001:0DB8:0:0:0:0:0:1'),opts),'2001:db8::1');
 assert.equal(serviceNetworkIdentity(req('192.0.2.1')),null);
 assert.equal(serviceNetworkIdentity({headers:req('192.0.2.1').headers},opts),null);
 assert.equal(serviceNetworkIdentity(req('192.0.2.1',{'cf-worker':'example.com'}),opts),null);
 for(const ip of ['999.1.1.1','01.2.3.4','192.0.2.1,192.0.2.2','fe80::1%eth0',':::','unknown'])assert.equal(serviceNetworkIdentity(req(ip),opts),null);
});
