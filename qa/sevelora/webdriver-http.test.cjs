const assert=require('node:assert/strict');
const http=require('node:http');
const {webdriverRequest,SESSION_DEADLINE_MS,COMMAND_DEADLINE_MS}=require('./webdriver-http.cjs');
(async()=>{
 const server=http.createServer((req,res)=>{
  let data='';req.on('data',chunk=>data+=chunk);
  req.on('end',()=>{
   if(req.url==='/session'){
    assert.equal(JSON.parse(data).capabilities.alwaysMatch.browserName,'Safari');
    setTimeout(()=>res.end(JSON.stringify({value:{sessionId:'fixture'}})),80);
   }else if(req.url==='/slow')setTimeout(()=>res.end('{"value":true}'),150);
   else if(req.url==='/invalid')res.end('not json');
   else if(req.url==='/failure'){res.statusCode=500;res.end('{"value":{"error":"unknown error","message":"fixture failure"}}')}
   else if(req.url==='/apple-error')res.end('{"value":{"error":"javascript error"}}');
   else res.end('{"value":true}');
  });
 });
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
 const origin='http://127.0.0.1:'+server.address().port;
 try{
  assert.ok(SESSION_DEADLINE_MS>300000&&COMMAND_DEADLINE_MS<SESSION_DEADLINE_MS);
  const started=await webdriverRequest(origin,'POST','/session',{capabilities:{alwaysMatch:{browserName:'Safari'}}},1000);
  assert.equal(started.value.sessionId,'fixture');
  assert.equal((await webdriverRequest(origin,'GET','/status',undefined,1000)).value,true);
  await assert.rejects(webdriverRequest(origin,'GET','/slow',undefined,25),/deadline exceeded/);
  await assert.rejects(webdriverRequest(origin,'GET','/invalid',undefined,1000),/invalid response/);
  await assert.rejects(webdriverRequest(origin,'GET','/failure',undefined,1000),/fixture failure/);
  await assert.rejects(webdriverRequest(origin,'GET','/apple-error',undefined,1000),/HTTP 200 javascript error/);
  assert.throws(()=>webdriverRequest('https://example.invalid','GET','/status'),/local test server/);
  console.log('WEBDRIVER_HTTP_CONTRACT=PASS');
 }finally{server.closeAllConnections();await new Promise(resolve=>server.close(resolve))}
})().catch(err=>{console.error(err);process.exitCode=1});
