// Bound bytes before decoding. Do not include raw request/credential bodies in errors.
export async function boundedJson(message,maxBytes){
 const declared=message.headers.get('content-length');
 if(declared!==null&&(!/^\d+$/.test(declared)||Number(declared)>maxBytes))throw Error('body size');
 if(!message.body)throw Error('empty body');
 const reader=message.body.getReader();const chunks=[];let length=0;
 try{
  while(true){
   const {done,value}=await reader.read();if(done)break;
   length+=value.byteLength;
   if(length>maxBytes){await reader.cancel();throw Error('body size');}
   chunks.push(value);
  }
  const bytes=new Uint8Array(length);let offset=0;
  for(const part of chunks){bytes.set(part,offset);offset+=part.byteLength;}
  return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
 }finally{reader.releaseLock();}
}
