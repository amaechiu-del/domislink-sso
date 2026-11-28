import {open} from 'node:fs/promises';
import {unsealCredentials} from './credential-envelope.mjs';
import {installStagingCredentials} from './install-staging-credentials.mjs';
// Read only a bounded regular encrypted file; no generated credentials or retry.
export async function recoverAndInstall({path,password,config,accountId,token,expectedVersionId,freeTierVerified,confirmInstallation,exclusiveOperatorConfirmed,fetcher=fetch,healthFetcher=fetch}){
 if(freeTierVerified!==true||confirmInstallation!==true||exclusiveOperatorConfirmed!==true)throw Error('Explicit installation confirmation required');
 const file=await open(path,'r');
 let envelope;
 try{
 const stat=await file.stat();
 if(!stat.isFile()||stat.size<1||stat.size>131072)throw Error('Invalid recovery file');
 const bytes=Buffer.alloc(131073);
 let offset=0;
 while(offset<bytes.length){
 const {bytesRead}=await file.read(bytes,offset,bytes.length-offset,null);
 if(!bytesRead)break;
 offset+=bytesRead;
 }
 if(offset!==stat.size||offset>131072)throw Error('Recovery file changed');
 envelope=new TextDecoder('utf-8',{fatal:true}).decode(bytes.subarray(0,offset));
 }finally{await file.close()}
 const secrets=unsealCredentials({config,accountId,envelope,password});
 const result=await installStagingCredentials({config,accountId,token,expectedVersionId,freeTierVerified,confirmInstallation,exclusiveOperatorConfirmed,fetcher,healthFetcher,secrets});
 return {...result,recoveryVerified:true};
}
