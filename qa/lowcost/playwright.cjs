const assert=require('node:assert/strict');
const fs=require('node:fs/promises');
const {join}=require('node:path');
const {snapshot,runSuite}=require('./compatibility-common.cjs');
const pw=require(process.env.PLAYWRIGHT_MODULE);
(async()=>{
  const mode=process.env.QA_BROWSER||'chrome',mobile=process.env.QA_MOBILE==='true';
  const label=process.env.QA_LABEL||mode;
  let browser,context,device,page;
  const errors=[];
  await fs.mkdir('qa-evidence',{recursive:true});
  try{
    if(mode==='android'){
      const devices=await pw._android.devices();
      assert.equal(devices.length,1,'Expected one Android emulator');
      device=devices[0];
      console.log('ANDROID_DEVICE='+device.model());
      context=await device.launchBrowser({pkg:'com.android.chrome',args:['--no-first-run','--no-default-browser-check','--disable-fre']});
      page=context.pages()[0]||await context.newPage();
    }else{
      const type=mode==='chrome'||mode==='msedge'||mode==='chromium'?'chromium':mode;
      const options={headless:true};
      if(mode==='chrome'||mode==='msedge')options.channel=mode;
      browser=await pw[type].launch(options);
      console.log('BROWSER_VERSION='+browser.version());
      const profile=process.env.QA_DEVICE?pw.devices[process.env.QA_DEVICE]:{viewport:{width:1366,height:900}};
      assert.ok(profile,'Unknown browser device profile');
      context=await browser.newContext({...profile,locale:'pt-PT',ignoreHTTPSErrors:false});
      page=await context.newPage();
    }
    page.on('pageerror',err=>errors.push(err.message));
    page.on('response',r=>{if(r.url().startsWith('https://www.lowcost-europa.eu/')&&r.status()>=500)errors.push('HTTP '+r.status()+' '+new URL(r.url()).pathname)});
    const driver={
      open:async url=>{
        const res=await page.goto(url,{waitUntil:'domcontentloaded',timeout:60000});
        return res?.status();
      },
      snapshot:()=>page.evaluate(snapshot),
      screenshot:name=>page.screenshot({path:join('qa-evidence',name+'.png'),timeout:30000}),
      photoSample:async(path)=>{
        const imgs=page.locator('img[data-product-image]');
        const checkAll=path.startsWith('/products/')||['/','/pt/','/es/'].includes(path);
        const count=checkAll?await imgs.count():Math.min(3,await imgs.count());
        for(let i=0;i<count;i++){
          const img=imgs.nth(i);
          await img.evaluate(el=>{document.documentElement.style.scrollBehavior='auto';el.parentElement.scrollIntoView({block:'center',behavior:'instant'});});
          await page.waitForFunction(index=>{
            const el=document.querySelectorAll('img[data-product-image]')[index];
            return el&&el.complete&&el.naturalWidth>0&&el.naturalHeight>0&&!el.hidden;
          },i,{timeout:25000}).catch(()=>{});
        }
        await page.evaluate(()=>{document.documentElement.style.scrollBehavior='auto';window.scrollTo(0,0);});
      },
      menuTest:async()=>{
        const menu=page.locator('.nav-menu summary');
        await menu.click({timeout:15000});
        assert.ok(await page.locator('.nav-menu').evaluate(el=>el.open),'Mobile menu did not open');
        await menu.click();
      },
      searchTest:async()=>{
        const input=page.locator('.search-form--hero input[name="q"]');
        await input.fill('HIFU');
        await Promise.all([page.waitForURL(u=>u.pathname==='/pesquisar/'&&u.searchParams.get('q')==='HIFU',{timeout:30000}),page.locator('.search-form--hero button[type="submit"]').click()]);
        await page.locator('[data-offer-card]').first().waitFor({state:'visible',timeout:15000});
      }
    };
    await runSuite(driver,{mobile:mobile||mode==='android',label});
    assert.deepEqual(errors,[],'JavaScript/server errors');
    console.log('BROWSER_JS_AND_HTTP_ERRORS=0');
  }finally{
    await context?.close().catch(()=>{});
    await browser?.close().catch(()=>{});
    await device?.close().catch(()=>{});
  }
})().catch(err=>{console.error(err);process.exitCode=1;});
