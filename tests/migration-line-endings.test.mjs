import test from 'node:test';import assert from 'node:assert/strict';import {execFileSync} from 'node:child_process';import {mkdtemp,rm,readFile,writeFile} from 'node:fs/promises';import {tmpdir} from 'node:os';import {join} from 'node:path';import {fileURLToPath} from 'node:url';
test('Git checkout preserves migration bytes even with Windows autocrlf enabled',async()=>{
 const root=fileURLToPath(new URL('../',import.meta.url));
 const dir=await mkdtemp(join(tmpdir(),'migration-git-'));
 const git=(...args)=>execFileSync('git',args,{cwd:dir,stdio:['ignore','pipe','pipe']});
 try{
 git('init');git('config','core.autocrlf','true');git('config','user.name','Fixture');git('config','user.email','fixture@example.invalid');
 await writeFile(join(dir,'.gitattributes'),await readFile(join(root,'.gitattributes')));
 const {mkdir}=await import('node:fs/promises');await mkdir(join(dir,'migrations'),{recursive:true});
 const path='migrations/0001_fixture.sql',bytes=Buffer.from('SELECT 1;\nSELECT 2;\n');
 await writeFile(join(dir,path),bytes);git('add','.');git('-c','commit.gpgsign=false','commit','-m','fixture');
 await rm(join(dir,path));git('checkout','--',path);assert.deepEqual(await readFile(join(dir,path)),bytes);
 }finally{await rm(dir,{recursive:true,force:true})}
});
