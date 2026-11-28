import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,writeFile,readFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {recoverAndInstall} from '../scripts/recover-and-install.mjs';
import {saveCredentialEnvelope} from '../scripts/credential-envelope.mjs';
import {generateStagingSecrets} from '../scripts/staging-signing.mjs';
test('recovery gate rejects bad backup or approval before any network operation',async()=>{
 const dir=await mkdtemp(join(tmpdir(),'recovery-gate-'));
 const password=Buffer.from('fixture-only-long-passphrase');
 try{
 const config=JSON.parse(await readFile(new URL('../wrangler.confidential-staging.example.jsonc',import.meta.url),'utf8'));
 const host=config.name+'.fixture.workers.dev';
 Object.assign(config.vars,{APP_ORIGIN:'https://'+host,SSO_ISSUER:'https://'+host,WEBAUTHN_RP_ID:host});
 config.d1_databases[0].database_id='12345678-1234-1234-1234-123456789abc';
 const accountId='a'.repeat(32),path=join(dir,'backup.enc');
 let calls=0;
 const fetcher=async()=>{calls++;throw Error('fixture network stop')};
 const opts={path,password,config,accountId,token:'fixture',freeTierVerified:true,confirmInstallation:true,exclusiveOperatorConfirmed:true,fetcher,healthFetcher:fetcher};
 await saveCredentialEnvelope({...opts,secrets:generateStagingSecrets()});
 await assert.rejects(recoverAndInstall({...opts,confirmInstallation:false}),/confirmation/);
 await assert.rejects(recoverAndInstall({...opts,password:Buffer.from('wrong-long-passphrase')}),/recovery rejected/);
 await assert.rejects(recoverAndInstall({...opts,accountId:'b'.repeat(32)}),/recovery rejected/);
 assert.equal(calls,0);
 await assert.rejects(recoverAndInstall(opts),/transport failed/);
 assert.equal(calls,1);
 await writeFile(path,'x'.repeat(131073));
 await assert.rejects(recoverAndInstall(opts),/Invalid recovery file/);
 assert.equal(calls,1);
 }finally{password.fill(0);await rm(dir,{recursive:true,force:true})}
});
