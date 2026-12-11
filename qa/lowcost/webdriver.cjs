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
    'appium:safariInitialUrl':'https://www.lowcost-europa.eu/'}:{browserName:'safari',acceptInsecureCerts:false};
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
      photoSample:async(path)=>{
        const count=await js("return document.querySelectorAll('img[data-product-image]').length;");
        const limit=(path.startsWith('/products/')||['/','/pt/','/es/'].includes(path))?count:Math.min(count,3);
        for(let i=0;i<limit;i++){
          await js("var el=document.querySelectorAll('img[data-product-image]')[arguments[0]];if(el){document.documentElement.style.scrollBehavior='auto';el.parentElement.scrollIntoView({block:'center',behavior:'instant'});}",[i]);
          for(let n=0;n<50;n++){
            if(await js("var el=document.querySelectorAll('img[data-product-image]')[arguments[0]];return !!(el&&el.complete&&el.naturalWidth>0&&el.naturalHeight>0&&!el.hidden);",[i]))break;
            await delay(500);
          }
        }
        await js("document.documentElement.style.scrollBehavior='auto';window.scrollTo(0,0);");
      },
      menuTest:async()=>{
        const e=await command('POST','/element',{using:'css selector',value:'.nav-menu summary'});
        const id=e['element-6066-11e4-a52e-4f735466cecf']||e.ELEMENT;
        await command('POST','/element/'+id+'/click',{});
        assert.ok(await js("return document.querySelector('.nav-menu').open;"),'Mobile menu did not open');
        await command('POST','/element/'+id+'/click',{});
      },
      searchTest:async()=>{
        const find=async selector=>{
          const e=await command('POST','/element',{using:'css selector',value:selector});
          return e['element-6066-11e4-a52e-4f735466cecf']||e.ELEMENT;
        };
        const input=await find('.search-form--hero input[name="q"]');
        await command('POST','/element/'+input+'/click',{});
        await command('POST','/element/'+input+'/value',{text:'HIFU',value:[...'HIFU']});
        const submit=await find('.search-form--hero button[type="submit"]');
        await command('POST','/element/'+submit+'/click',{});
        let found=false;
        for(let i=0;i<40;i++){if(await js("return location.pathname==='/pesquisar/'&&new URLSearchParams(location.search).get('q')==='HIFU'&&!!document.querySelector('[data-offer-card]');")){found=true;break;}await delay(500);}
        assert.ok(found,'Native Safari global search failed');
      }
    };
    await runSuite(driver,{mobile,label:mobile?'iOS simulator / native Mobile Safari':'macOS / native Safari'});
  }finally{await command('DELETE','',undefined).catch(()=>{});}
})().catch(err=>{console.error(err);process.exitCode=1;});
