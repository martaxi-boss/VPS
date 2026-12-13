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
    page.on('response',r=>{if(r.url().startsWith('https://sevelora.eu/')&&r.status()>=500)errors.push('HTTP '+r.status()+' '+new URL(r.url()).pathname)});
    const driver={
      open:async url=>{
        const res=await page.goto(url,{waitUntil:'domcontentloaded',timeout:60000});
        return res?.status();
      },
      snapshot:()=>page.evaluate(snapshot),
      screenshot:name=>page.screenshot({path:join('qa-evidence',name+'.png'),timeout:30000}),
      searchTest:async()=>{
        const input=page.locator('input[aria-label="Pesquisar produtos"]');
        await input.waitFor({state:'visible',timeout:20000});
        await input.fill('qa-sem-resultados-999999999999');
        await page.locator('.no-results').waitFor({state:'visible',timeout:15000});
        await input.fill('');
        await page.locator('.real-product-card').first().waitFor({state:'visible',timeout:15000});
        assert.equal(await input.inputValue(),'');
        await input.fill('qa-sem-resultados-999999999999');
        await page.locator('.no-results').waitFor({state:'visible',timeout:15000});
        await page.getByRole('button',{name:'Limpar pesquisa'}).click();
        await page.locator('.real-product-card').first().waitFor({state:'visible',timeout:15000});
        assert.equal(await input.inputValue(),'');
        await page.goto('https://sevelora.eu/pt/categoria/estimuladores',{waitUntil:'domcontentloaded'});
        const filter=page.locator('.retail-subnav a[href*="tipo="]').first();
        await Promise.all([page.waitForURL(u=>u.pathname==='/pt/catalogo'&&u.searchParams.has('tipo'),{timeout:20000}),filter.click()]);
        await page.locator('.real-product-card').first().waitFor({state:'visible',timeout:15000});
        console.log('LIVE_CATEGORY_NAVIGATION=PASS');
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
