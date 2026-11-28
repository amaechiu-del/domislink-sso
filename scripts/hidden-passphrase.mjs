// Raw terminal input only; no shell arguments, environment variables or echo.
export async function hiddenPassphrase({input=process.stdin,output=process.stderr,prompt='Recovery passphrase: '}={}){
 if(!input.isTTY||!output.isTTY||typeof input.setRawMode!=='function'||input.isRaw||input.listenerCount('data')!==0)throw Error('Dedicated interactive terminal required');
 const bytes=Buffer.alloc(1024);let length=0;
 const wasPaused=input.isPaused();
 try{
 output.write(prompt);
 input.setRawMode(true);
 return await new Promise((resolve,reject)=>{
 const cleanup=()=>{input.off('data',onData);input.off('error',onError);input.off('end',onError);input.off('close',onError)};
 const fail=()=>{cleanup();reject(Error('Passphrase entry cancelled or invalid'))};
 const onError=()=>fail();
 const onData=chunk=>{
 if(!Buffer.isBuffer(chunk))return fail();
 for(let i=0;i<chunk.length;i++){
 const b=chunk[i];
 if(b===3||b===4||b===27)return fail();
 if(b===13||b===10){
 if(i!==chunk.length-1&&!(b===13&&i===chunk.length-2&&chunk[i+1]===10))return fail();
 if(length<16)return fail();
 cleanup();resolve(Buffer.from(bytes.subarray(0,length)));return;
 }
 if(b===8||b===127){if(length)bytes[--length]=0;continue}
 if(b<32||b>126||length===bytes.length)return fail();
 bytes[length++]=b;
 }
 };
 input.on('data',onData);input.once('error',onError);input.once('end',onError);input.once('close',onError);input.resume();
 });
 }finally{bytes.fill(0);input.setRawMode(false);if(wasPaused)input.pause();output.write('\n')}
}
