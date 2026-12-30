// Offline test of the Apps Script endpoint using service stubs. No Google calls.
const assert=require('node:assert/strict');const fs=require('node:fs');const vm=require('node:vm');const crypto=require('node:crypto');
const secret='a'.repeat(64), props={SEVELORA_SECRET:secret};let calls=0;
const p={getProperty:k=>props[k]??null,setProperties:o=>Object.assign(props,o)};
const ctx={PropertiesService:{getScriptProperties:()=>p},ContentService:{MimeType:{JSON:'json'},createTextOutput:t=>({setMimeType:()=>JSON.parse(t)})},Utilities:{Charset:{UTF_8:'UTF-8'},computeHmacSha256Signature:(a,b)=>Array.from(crypto.createHmac('sha256',b).update(a,'utf8').digest())},LockService:{getScriptLock:()=>({tryLock:()=>true,releaseLock:()=>{}})},LanguageApp:{translate:t=>{calls++;return 'Mock '+t}},console};
vm.createContext(ctx);vm.runInContext(fs.readFileSync(__dirname+'/../google/sevelora/Code.gs','utf8'),ctx);
const make=(ts,key=secret,lang='fr')=>{const payload=JSON.stringify({timestamp:ts,items:[{id:'b'.repeat(64),lang,text:'Texto de teste 10 cm.'}]});return {postData:{contents:JSON.stringify({payload,signature:crypto.createHmac('sha256',key).update(payload).digest('hex')})}}};
let now=Date.now();assert.equal(ctx.doPost(make(now,'c'.repeat(64))).ok,false);assert.equal(calls,0);assert.equal(ctx.doPost(make(now,secret,'xx')).ok,false);assert.equal(calls,0);assert.equal(ctx.doPost(make(now)).ok,true);assert.equal(calls,1);assert.equal(ctx.doPost(make(now)).error,'REPLAY_OR_CLOCK');assert.equal(calls,1);props.QUOTA_USED='4000';assert.equal(ctx.doPost(make(now+1)).error,'LOCAL_QUOTA_LIMIT');assert.equal(calls,1);console.log('PASS signed request, invalid secret, language restriction, replay and quota cap');

props.QUOTA_USED='0.5';assert.equal(ctx.doPost(make(now+2)).error,'INVALID_QUOTA_STATE');assert.equal(calls,1);props.QUOTA_USED='0';props.QUOTA_SINCE=String(now+100000);assert.equal(ctx.doPost(make(now+3)).error,'INVALID_QUOTA_STATE');assert.equal(calls,1);console.log('PASS invalid quota state fails closed');

// Test the *source protocol's* budget independently of the Python per-run cap.
// These are simulated property values and a controlled clock, not the live
// Workspace account's budget or a query to the deployed Google endpoint.
const h=60*60*1000;
let clock=Date.UTC(2026,0,2,0,1),since=clock-2*h;
ctx.Date={now:()=>clock};
const makeBatch=(items)=>{
  const payload=JSON.stringify({timestamp:clock++,items});
  return {postData:{contents:JSON.stringify({payload,signature:crypto.createHmac('sha256',secret).update(payload).digest('hex')})}};
};
const jobs=Array.from({length:128},(_,i)=>({id:i.toString(16).padStart(64,'0'),lang:'en',text:'Fictional field '+i}));
const reset=(used)=>{since=clock-2*h;Object.assign(props,{LAST_TIMESTAMP:'0',QUOTA_SINCE:String(since),QUOTA_USED:String(used)});};
let ack=new Set(),attempts=[];
const translateUnique=(text)=>{
  attempts.push(text);assert.ok(!ack.has(text));ack.add(text);return 'Mock '+text;
};
ctx.LanguageApp.translate=translateUnique;
reset(3872); // 128 units available in the fixture, not a confirmed live balance.
for(let i=0;i<120;i+=12)assert.equal(ctx.doPost(makeBatch(jobs.slice(i,i+12))).results.length,12);
assert.equal(Number(props.QUOTA_USED),3992);assert.equal(ack.size,120);
clock+=h; // same night, next normal hourly retry.
assert.equal(ctx.doPost(makeBatch(jobs.slice(120))).results.length,8);
assert.equal(Number(props.QUOTA_USED),4000);assert.equal(ack.size,128);assert.equal(attempts.length,128);

ack.clear();attempts=[];
reset(3880); // 120 units available; next 8 must wait.
for(let i=0;i<120;i+=12)assert.equal(ctx.doPost(makeBatch(jobs.slice(i,i+12))).results.length,12);
clock+=h;
assert.equal(ctx.doPost(makeBatch(jobs.slice(120))).error,'LOCAL_QUOTA_LIMIT');
assert.equal(Number(props.QUOTA_USED),4000);assert.equal(attempts.length,120);
clock=since+24*h;
assert.equal(ctx.doPost(makeBatch(jobs.slice(120))).results.length,8);
assert.equal(Number(props.QUOTA_USED),8);assert.equal(ack.size,128);assert.equal(attempts.length,128);

// An interrupted response reserves the entire batch even if only one
// candidate is returned. Never assume unacknowledged jobs cost nothing.
ack.clear();attempts=[];
reset(3988);
ctx.LanguageApp.translate=text=>{
  if(attempts.length===1){attempts.push(text);throw Error('fictional provider failure');}
  return translateUnique(text);
};
let partial=ctx.doPost(makeBatch(jobs.slice(0,12)));
assert.equal(partial.interrupted,true);assert.equal(partial.results.length,1);
assert.equal(Number(props.QUOTA_USED),4000);assert.equal(attempts.length,2);
clock+=h;
assert.equal(ctx.doPost(makeBatch(jobs.slice(1,12))).error,'LOCAL_QUOTA_LIMIT');
assert.equal(attempts.length,2);
clock=since+24*h;ctx.LanguageApp.translate=translateUnique;
assert.equal(ctx.doPost(makeBatch(jobs.slice(1,12))).results.length,11);
assert.equal(ack.size,12);assert.equal(attempts.length,13);
assert.equal(Number(props.QUOTA_USED),11);
console.log('PASS source quota: 120+8 same night when reserved budget allows; wait after exhaustion; interrupted reservations are charged');
