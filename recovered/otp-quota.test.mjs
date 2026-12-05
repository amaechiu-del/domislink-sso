import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {issueOtp,verifyOtp} from './otp.mjs';
function fixture(t){const db=new DatabaseSync(':memory:');t.after(()=>db.close());db.exec(readFileSync(new URL('./email-otp-challenge-candidate.sql',import.meta.url),'utf8'));const env={EMAIL_OTP_HMAC_SECRET:'test-only-secret-12345678901234567890',DB:{prepare(sql){return {bind(...args){return {async run(){return db.prepare(sql).run(...args)},async first(){return db.prepare(sql).get(...args)}}}}}}};const binding={subject:'alice',purpose:'verification',recipient:'alice@example.test'};return {db,env,binding};}
test('recipient quota survives subject rotation',async t=>{const {env,binding}=fixture(t);for(let i=0;i<5;i++)await issueOtp(env,{...binding,subject:'user'+i},1000+i*60);await assert.rejects(issueOtp(env,{...binding,subject:'new'},1300),/otp_hourly_limit/);await issueOtp(env,{...binding,subject:'new',recipient:'new@example.test'},1300);});
test('subject quota survives recipient rotation',async t=>{const {env,binding}=fixture(t);for(let i=0;i<5;i++)await issueOtp(env,{...binding,recipient:`user${i}@example.test`},1000+i*60);await assert.rejects(issueOtp(env,{...binding,recipient:'new@example.test'},1300),/otp_hourly_limit/);await issueOtp(env,{...binding,subject:'new',recipient:'new@example.test'},1300);});
