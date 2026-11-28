import {readFile,readdir} from 'node:fs/promises';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import {validateStaging} from './validate-staging.mjs';
import {verifyAccountDatabase} from './account-api.mjs';
const baseline=JSON.parse(await readFile(new URL('./migration-baseline.json',import.meta.url),'utf8'));
export async function verifyMigrationBaseline(directory){
 const entries=(await readdir(directory,{withFileTypes:true})).filter(e=>e.name.toLowerCase().endsWith('.sql')).sort((a,b)=>a.name.localeCompare(b.name));
 if(entries.length!==baseline.migrations.length||entries.some((e,i)=>!e.isFile()||e.name!==baseline.migrations[i].name))throw Error('Unexpected migration inventory');
 const migrations=[];
 for(const [i,e] of entries.entries()){
 const bytes=await readFile(join(directory,e.name));
 if(!bytes.length||bytes.length>1048576||createHash('sha1').update('blob '+bytes.length+'\0').update(bytes).digest('hex')!==baseline.migrations[i].gitBlobSha)throw Error('Migration baseline mismatch');
 migrations.push({name:e.name,sha256:createHash('sha256').update(bytes).digest('hex')});
 }
 return {migrations,sourceRevision:baseline.sourceRevision,baselineMatched:true,migrationAuthorized:false};
}
export async function inspectMigrationPreflight({config,accountId,token,freeTierVerified,directory,fetcher=fetch}){
 if(freeTierVerified!==true)throw Error('Free tier confirmation required');
 validateStaging(config);
 const plan=await verifyMigrationBaseline(directory),databaseId=config.d1_databases[0].database_id;
 await verifyAccountDatabase({accountId,databaseId,token,fetcher});
 async function query(sql){
 const response=await fetcher('https://api.cloudflare.com/client/v4/accounts/'+accountId+'/d1/database/'+databaseId+'/query',{method:'POST',headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},body:JSON.stringify({sql,params:[]}),redirect:'error',signal:AbortSignal.timeout(15000)});
 if(!response.ok)throw Error('Ledger query failed');
 const body=await response.json();
 if(body?.success!==true||!Array.isArray(body.result)||body.result.length!==1||body.result[0]?.success!==true||!Array.isArray(body.result[0].results))throw Error('Ledger response rejected');
 return body.result[0].results;
 }
 const objects=await query("SELECT name,type FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*' AND name NOT GLOB '_cf_*' ORDER BY name");
 if(objects.some(o=>typeof o?.name!=='string'||typeof o?.type!=='string'))throw Error('Invalid schema inventory');
 const ledger=objects.filter(o=>o.name==='d1_migrations');
 if(!ledger.length&&objects.length)throw Error('Nonempty database without migration ledger');
 if(ledger.length&&(ledger.length!==1||ledger[0].type!=='table'))throw Error('Invalid migration ledger');
 const rows=ledger.length?await query('SELECT id,name FROM d1_migrations ORDER BY id LIMIT 9'):[];
 if(rows.length>plan.migrations.length||rows.some((r,i)=>r?.name!==plan.migrations[i].name||!Number.isSafeInteger(r.id)||r.id<1||(i>0&&r.id<=rows[i-1].id)))throw Error('Unexpected migration history');
 return {...plan,identityVerified:true,ledgerVerified:true,applied:rows.map(r=>r.name),pending:plan.migrations.slice(rows.length).map(m=>m.name),appliedContentVerified:false,remoteSchemaVerified:false,independentApprovalVerified:false};
}
