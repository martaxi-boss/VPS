'use strict';
const assert=require('node:assert/strict');
const vm=require('node:vm');
const {nativePageStatus}=require('./webdriver-status.cjs');
const url='https://sevelora.eu/pt/inicio';
function browser(fetcher,href=url){
  const window={};
  const context=vm.createContext({window,location:{href},document:{readyState:'complete'},fetch:fetcher});
  return {window,context,js:async(script,args=[])=>{
    context.args=args;
    return vm.runInContext('(function(){'+script+'}).apply(null,args)',context);
  }};
}
(async()=>{
  for(const status of [200,404,503]){
    let count=0;
    const b=browser(async(href,opts)=>{
      assert.equal(href,url);
      assert.equal(opts.cache,'no-store');
      assert.equal(opts.credentials,'same-origin');
      count++;return {status};
    });
    assert.equal(await nativePageStatus(b.js,url),status);
    assert.equal(count,1);
  }
  const offline=browser(async()=>{throw Error('offline')});
  await assert.rejects(nativePageStatus(offline.js,url),/HTTP request failed/);
  const moved=browser(async()=>({status:200}),url+'?wrong=1');
  await assert.rejects(nativePageStatus(moved.js,url),/Unexpected native navigation/);
  const hanging=browser(()=>new Promise(()=>{}));
  await assert.rejects(nativePageStatus(hanging.js,url,{timeoutMs:30}),/timed out/);
  const lost=browser(()=>new Promise(()=>{}));
  await assert.rejects(nativePageStatus(lost.js,url,{wait:async()=>{delete lost.window.__seveloraQaHttpProbe}}),/lost its document/);
  console.log('NATIVE_WEBDRIVER_HTTP_PROBE=PASS');
})().catch(err=>{console.error(err);process.exitCode=1});
