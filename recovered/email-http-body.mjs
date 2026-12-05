export async function readEmailWebhookBody(request) {
 const limit=262144;
 const declared=request.headers.get('content-length');
 if(declared!==null&&(!/^\d+$/.test(declared)||Number(declared)>limit))throw Error('webhook_body_invalid');
 if(!request.body)throw Error('webhook_body_invalid');
 const reader=request.body.getReader();
 const decoder=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true});
 let size=0, body='';
 try {
  while(true){const {done,value}=await reader.read();if(done)break;size+=value.byteLength;if(size>limit)throw Error('webhook_body_invalid');body+=decoder.decode(value,{stream:true});}
  return body+decoder.decode();
 } catch(error){await reader.cancel().catch(()=>{});throw error;}finally{reader.releaseLock();}
}
