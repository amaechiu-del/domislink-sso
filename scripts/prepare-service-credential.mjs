import {randomBytes,createHash} from 'node:crypto';
import {writeFileSync} from 'node:fs';
const [mode,client,subject,audience,oldHash]=process.argv.slice(2);
if(!['provision','rotate'].includes(mode)||!/^[-A-Za-z0-9_]{3,100}$/.test(client||'')||!/^service:[-A-Za-z0-9_]{3,100}$/.test(subject||'')||!/^[-A-Za-z0-9_.:]{3,100}$/.test(audience||'')||(mode==='rotate'&&!/^[a-f0-9]{64}$/.test(oldHash||'')))throw Error('Usage: provision|rotate client service:subject audience [oldHash]');
const secret=randomBytes(32).toString('base64url'),hash=createHash('sha256').update(secret).digest('hex');
const sql=mode==='provision'?
 "INSERT INTO sso_service_principals(client_id,subject,secret_hash,enabled) VALUES('"+client+"','"+subject+"','"+hash+"',0);\nINSERT INTO sso_service_grants VALUES('"+client+"','"+audience+"','pay:lifecycle');\n":
 "UPDATE sso_service_principals SET secret_hash='"+hash+"' WHERE client_id='"+client+"' AND subject='"+subject+"' AND secret_hash='"+oldHash+"';\n";
writeFileSync('service-'+client+'.secret',secret+'\n',{mode:0o600,flag:'wx'});
writeFileSync('service-'+client+'.sql',sql,{mode:0o600,flag:'wx'});
console.log('Offline files created. Do not commit either file. Review SQL, verify exactly one affected principal, and configure the Worker secret through authenticated administration. Provisioned principals remain disabled.');
