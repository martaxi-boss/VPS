'use strict';
const assert=require('node:assert/strict');
const {randomUUID}=require('node:crypto');
const delay=ms=>new Promise(resolve=>setTimeout(resolve,ms));

// Use ordinary synchronous WebDriver commands to start and observe a fetch
// in the native browser. The browser request itself remains asynchronous.
// No W3C execute/async callback channel, host-side HTTP fallback or assumed
// status. A failed request, lost document or timeout must fail the test.
async function nativePageStatus(js,url,{wait=delay,timeoutMs=45000}={}){
  const expires=Date.now()+timeoutMs;
  let ready=false;
  while(Date.now()<expires){
    if(await js('return document.readyState')==='complete'){ready=true;break}
    await wait(250);
  }
  assert.ok(ready,'Native browser document did not finish loading');
  const actual=await js('return location.href');
  assert.equal(actual,url,'Unexpected native navigation before HTTP probe');
  const token=randomUUID();
  const started=await js(
    "var p={token:arguments[0],href:location.href,status:null};window.__seveloraQaHttpProbe=p;fetch(p.href,{cache:'no-store',credentials:'same-origin'}).then(function(r){p.status=r.status},function(){p.status=0});return p.token;",
    [token]);
  assert.equal(started,token,'Native browser did not initialize HTTP probe');
  while(Date.now()<expires){
    const status=await js("var p=window.__seveloraQaHttpProbe;return !p||p.token!==arguments[0]||p.href!==location.href?-1:p.status;",[token]);
    if(status!==null){
      assert.ok(Number.isInteger(status)&&status>=100&&status<=599,
        status===0?'Native browser HTTP request failed':'Native browser HTTP probe lost its document or returned an invalid status');
      return status;
    }
    await wait(250);
  }
  throw Error('Native browser HTTP probe timed out');
}
module.exports={nativePageStatus};
