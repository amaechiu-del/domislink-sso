import {readFile,realpath,lstat} from 'node:fs/promises';
import {resolve,dirname,basename,join,relative,isAbsolute} from 'node:path';
import {homedir} from 'node:os';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {timingSafeEqual} from 'node:crypto';
import {validateStaging} from './validate-staging.mjs';
import {hiddenPassphrase} from './hidden-passphrase.mjs';
import {prepareStagingCredentials} from './prepare-staging-credentials.mjs';
import {saveCredentialEnvelope,unsealCredentials} from './credential-envelope.mjs';
import {recoverAndInstall} from './recover-and-install.mjs';
const inside=(root,p)=>{const rel=relative(root,p);return rel===''||(!isAbsolute(rel)&&rel!=='..'&&!rel.startsWith('..'+(process.platform==='win32'?'\\':'/')))};
async function backupPath(path){
 const root=await realpath(fileURLToPath(new URL('../',import.meta.url)));
 const home=await realpath(homedir());
 const dir=await realpath(dirname(resolve(path)));
 const p=join(dir,basename(path));
 if(!inside(home,dir)||inside(root,p)||!p.endsWith('.credentials.enc'))throw Error('Use a private home directory outside repository');
 const stat=await lstat(dir);
 if(!stat.isDirectory()||(process.platform!=='win32'&&(stat.mode&0o077)!==0))throw Error('Private directory required');
 return p;
}
export async function main(args,env,{prompt=hiddenPassphrase,prepare=prepareStagingCredentials,save=saveCredentialEnvelope,install=recoverAndInstall,read=readFile,locate=backupPath,log=console.log}={}){
 const [phase,configPath,path,version,approval]=args;
 const installing=phase==='install';
 if(!['prepare','install'].includes(phase)||!configPath||!path||args.length!==(installing?5:3)||env.DOMISLINK_FREE_TIER_CONFIRMED!=='true'||!env.CLOUDFLARE_ACCOUNT_ID||!env.CLOUDFLARE_API_TOKEN||(installing&&(!/^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(version)||approval!=='--confirm-exclusive-staging-install')))return 2;
 let password,confirmation;
 try{
 const config=JSON.parse(await read(configPath,'utf8'));validateStaging(config);
 const target=await locate(path);
 const options={config,accountId:env.CLOUDFLARE_ACCOUNT_ID,token:env.CLOUDFLARE_API_TOKEN,freeTierVerified:true};
 password=await prompt({prompt:'Recovery passphrase: '});
 if(installing){
 const result=await install({...options,path:target,password,expectedVersionId:version,confirmInstallation:true,exclusiveOperatorConfirmed:true});
 if(result.recoveryVerified!==true||result.allPresent!==true)throw Error('Unexpected installation result');
 log(JSON.stringify({recoveryVerified:true,allPresent:true,valuesVerified:false,postInstallVersionVerified:false,deploymentAuthorized:false}));
 }else{
 confirmation=await prompt({prompt:'Confirm recovery passphrase: '});
 if(password.length!==confirmation.length||!timingSafeEqual(password,confirmation))throw Error('Passphrases differ');
 const {secrets}=await prepare(options);
 await save({...options,path:target,password,secrets});
 const recovered=unsealCredentials({...options,password,envelope:await read(target,'utf8')});
 if(Object.keys(secrets).some(k=>secrets[k]!==recovered[k]))throw Error('Recovery mismatch');
 log(JSON.stringify({encryptedBackupWritten:true,recoveryVerified:true,installationAuthorized:false}));
 }
 return 0;
 }catch{log(installing?'Installation stopped; reconcile inventory before retry.':'Preparation stopped; inspect encrypted backup before retry.');return 1}
 finally{password?.fill(0);confirmation?.fill(0)}
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href)process.exitCode=await main(process.argv.slice(2),process.env);
