import test from 'node:test';
import assert from 'node:assert/strict';
import {PassThrough} from 'node:stream';
import {hiddenPassphrase} from '../scripts/hidden-passphrase.mjs';
function terminal(){
 const input=new PassThrough(),output=new PassThrough();let displayed='';
 input.isTTY=true;output.isTTY=true;input.isRaw=false;input.setRawMode=v=>{input.isRaw=v};input.pause();
 output.on('data',x=>{displayed+=x.toString()});
 return {input,output,displayed:()=>displayed};
}
test('hidden terminal input never echoes and restores terminal on success and cancellation',async()=>{
 const t=terminal();const p=hiddenPassphrase(t);assert.equal(t.input.isRaw,true);
 t.input.write(Buffer.from('fixture-long-passphrase\r'));const value=await p;
 assert.equal(value.toString(),'fixture-long-passphrase');value.fill(0);
 assert.equal(t.input.isRaw,false);assert.equal(t.input.listenerCount('data'),0);assert.ok(!t.displayed().includes('fixture'));
 const q=hiddenPassphrase(t);t.input.write(Buffer.from([3]));await assert.rejects(q,/cancelled/);assert.equal(t.input.isRaw,false);
 const bad=hiddenPassphrase(t);t.input.write(Buffer.from('short\r'));await assert.rejects(bad,/invalid/);assert.equal(t.input.isRaw,false);
 t.input.isTTY=false;await assert.rejects(hiddenPassphrase(t),/interactive terminal/);
});
