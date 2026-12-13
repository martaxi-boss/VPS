const assert=require('node:assert/strict');
const fs=require('node:fs/promises');
const {snapshot,runSuite,delay}=require('./compatibility-common.cjs');
const mobile=process.env.QA_IOS==='true';
const endpoint=process.env.WEBDRIVER_URL||'http://127.0.0.1:4444';
async function req(method,path,body){
  const response=await fetch(endpoint+path,{method,headers:{'content-type':'application/json'},...(body===undefined?{}:{body:JSON.stringify(body)}),signal:AbortSignal.timeout(600000)});
  const raw=await response.text();
  let json;
  try{json=JSON.parse(raw)}catch{throw Error('WebDriver invalid response: '+response.status);}
  if(!response.ok||json.value?.error)throw Error('WebDriver '+path+' '+(json.value?.message||response.status));
  return json;
}
(async()=>{
  await fs.mkdir('qa-evidence',{recursive:true});
  const caps=mobile?{platformName:'iOS',browserName:'Safari','appium:automationName':'XCUITest',
    'appium:udid':process.env.IOS_UUID,'appium:deviceName':process.env.IOS_NAME,
    'appium:platformVersion':process.env.IOS_VERSION,
    'appium:isHeadless':false,'appium:showXcodeLog':true,
    'appium:wdaStartupRetries':1,'appium:newCommandTimeout':180,'appium:wdaLaunchTimeout':180000,
    'appium:webviewConnectTimeout':60000,'appium:webviewConnectRetries':60,
    'appium:enableAsyncExecuteFromHttps':true,
    'appium:safariInitialUrl':'https://sevelora.eu/'}:{browserName:'safari',acceptInsecureCerts:false};
  const started=await req('POST','/session',{capabilities:{alwaysMatch:caps}});
  const id=started.value?.sessionId||started.sessionId;
  assert.ok(id,'No WebDriver session');
  console.log('NATIVE_WEBDRIVER_CAPABILITIES='+JSON.stringify(started.value?.capabilities||{}));
  const command=(method,path,body)=>req(method,'/session/'+id+path,body).then(r=>r.value);
  const js=(script,args=[])=>command('POST','/execute/sync',{script,args});
  try{
    await command('POST','/timeouts',{script:45000,pageLoad:60000,implicit:0});
    const driver={
      open:async url=>{
        await command('POST','/url',{url});
        for(let i=0;i<20;i++){if(await js('return document.readyState')!=='loading')break;await delay(500);}
        return await command('POST','/execute/async',{script:"var done=arguments[arguments.length-1];fetch(location.href,{cache:'no-store'}).then(r=>done(r.status)).catch(()=>done(0));",args:[]});
      },
      snapshot:()=>js('return ('+snapshot.toString()+')();'),
      screenshot:async name=>fs.writeFile('qa-evidence/'+name+'.png',Buffer.from(await command('GET','/screenshot'),'base64')),
      searchTest:async()=>{
        const e=await command('POST','/element',{using:'css selector',value:'input[aria-label="Pesquisar produtos"]'});
        const eid=e['element-6066-11e4-a52e-4f735466cecf']||e.ELEMENT;
        assert.ok(eid);
        await command('POST','/element/'+eid+'/click',{});
        const query='qa-sem-resultados-999999999999';
        await command('POST','/element/'+eid+'/value',{text:query,value:[...query]});
        let empty=false;
        for(let i=0;i<20;i++){if(await js("return !!document.querySelector('.no-results')")){empty=true;break;}await delay(500);}
        assert.ok(empty,'Native Safari search did not filter');
        const reset=await command('POST','/element',{using:'css selector',value:'button[aria-label="Limpar pesquisa"]'});
        const bid=reset['element-6066-11e4-a52e-4f735466cecf']||reset.ELEMENT;
        assert.ok(bid,'Explicit clear button missing');
        await command('POST','/element/'+bid+'/click',{});
        let restored=false;
        for(let i=0;i<20;i++){if(await js("return !!document.querySelector('.real-product-card')")){restored=true;break;}await delay(500);}
        assert.ok(restored,'Catalog did not recover after clear');
        assert.equal(await js("return document.querySelector('input[aria-label=\"Pesquisar produtos\"]').value"),'');
        await command('POST','/url',{url:'https://sevelora.eu/pt/categoria/estimuladores'});
        const filter=await command('POST','/element',{using:'css selector',value:'.retail-subnav a[href*="tipo="]'});
        const fid=filter['element-6066-11e4-a52e-4f735466cecf']||filter.ELEMENT;
        await command('POST','/element/'+fid+'/click',{});
        let navigated=false;
        for(let i=0;i<30;i++){
          if(await js("return location.pathname==='/pt/catalogo'&&new URLSearchParams(location.search).has('tipo')&&!!document.querySelector('.real-product-card')")){navigated=true;break;}
          await delay(500);
        }
        assert.ok(navigated,'Native Safari category navigation failed');
        console.log('LIVE_CATEGORY_NAVIGATION=PASS');
      }
    };
    await runSuite(driver,{mobile,label:mobile?'iOS simulator / native Mobile Safari':'macOS / native Safari'});
  }finally{await command('DELETE','',undefined).catch(()=>{});}
})().catch(err=>{console.error(err);process.exitCode=1;});
