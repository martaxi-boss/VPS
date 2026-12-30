const assert=require('node:assert/strict');
const BASE='https://sevelora.eu';
function qaUrl(path){
  const u=new URL(path,BASE);
  assert.equal(u.origin,BASE);
  u.searchParams.set('_sevelora_qa','navigation-v1');
  return u.href;
}
const marker='SEVELORA_COMPATIBILITY_PASS';
const delay=ms=>new Promise(r=>setTimeout(r,ms));
function snapshot(){
  const q=s=>document.querySelector(s);
  const a=q('.real-product-card a[href^="/pt/produto/"]');
  const cat=q('a.retail-photo-card[href^="/pt/categoria/"]');
  const link=q('.product-detail a[rel~="sponsored"],.real-product-card a[rel~="sponsored"]');
  const img=q('.real-product-card .real-product-image img')||q('.product-detail img');
  const w=document.documentElement;
  return {url:location.href,title:document.title,heading:q('h1')?.innerText||'',
    viewport:w.clientWidth,scrollWidth:w.scrollWidth,ua:navigator.userAgent,
    body:document.body?.innerText?.slice(0,500)||'',
    cards:document.querySelectorAll('.real-product-card').length,
    product:a?.getAttribute('href')||'',category:cat?.getAttribute('href')||'',
    affiliate:link?{href:link.href,rel:link.rel,target:link.target}:null,
    image:img?{complete:img.complete,width:img.naturalWidth}:null,
    search:!!q('input[aria-label="Pesquisar produtos"]')};
}
function verifyPage(s,path,mobile){
  const u=new URL(s.url);
  assert.equal(u.origin,BASE,'Unexpected origin (HTTPS/DNS/redirect)');
  assert.equal(u.pathname,path,'Unexpected redirect');
  assert.ok(s.title&&s.heading&&s.body,'Empty page or missing heading');
  assert.doesNotMatch(s.body,/Application error:|Internal Server Error|This site can.t be reached|Safari cannot open the page/i);
  assert.ok(s.scrollWidth<=s.viewport+4,'Horizontal overflow: '+s.scrollWidth+'/'+s.viewport);
  if(mobile)assert.ok(s.viewport<=650,'Mobile viewport not applied: '+s.viewport);
  const route=path.startsWith('/pt/')?path.slice(3):path;
  if(route==='/catalogo'||route.startsWith('/categoria/')&&route!=='/categoria/vitalidade-sexual'){
    assert.ok(s.cards>0,'Empty catalog or category');
    assert.ok(s.search,'Search unavailable');
  }
  if(route==='/catalogo'||route.startsWith('/produto/')){
    assert.ok(s.affiliate,'Affiliate button absent');
    const url=new URL(s.affiliate.href);
    assert.equal(url.origin,'https://www.vivelavita.com');
    assert.equal(url.searchParams.get('af'),'WBOCBOLI');
    assert.equal(url.searchParams.get('utm_campaign'),'feed');
    assert.match(s.affiliate.rel,/\bsponsored\b/);
    assert.ok(!s.affiliate.target||s.affiliate.target==='_self','Unexpected new tab');
  }
  if(route==='/catalogo')assert.ok(s.image?.complete&&s.image.width>0,'Catalog image did not load');
  if(route==='/categoria/vitalidade-sexual')assert.ok(!s.affiliate,'Independent page must have no purchase link');
}
async function runSuite(driver,{mobile=false,label}){
  let results=[];
  async function visit(path){
    const start=Date.now();
    const status=await driver.open(qaUrl(path));
    assert.equal(status,200,'HTTP '+path+': '+status);
    let s;
    for(let i=0;i<30;i++){
      s=await driver.snapshot();
      if(s.heading&&s.body&&(path!=='/pt/catalogo'||s.cards>0&&s.image?.complete&&s.image.width>0))break;
      await delay(500);
    }
    await driver.screenshot(path.replace(/[^a-z0-9]+/gi,'-').replace(/^-|-$/g,'')||'home');
    verifyPage(s,path,mobile);
    const item={path,http:status,heading:s.heading,viewport:s.viewport,scrollWidth:s.scrollWidth,ms:Date.now()-start};
    results.push(item);console.log('PAGE_PASS='+JSON.stringify(item));
    return s;
  }
  let home=await visit('/pt/inicio');
  assert.ok(home.category,'Category link missing');
  let catalog=await visit('/pt/catalogo');
  assert.match(catalog.product,/^\/pt\/produto\/\d+(?:-\d+)?$/);
  await driver.searchTest();
  console.log('CATALOG_SEARCH=PASS');
  await visit(home.category);
  await visit(catalog.product);
  await visit('/categoria/vitalidade-sexual');
  await visit('/pt/sobre');
  await visit('/pt/afiliacao');
  console.log(marker+'='+JSON.stringify({platform:label,ua:catalog.ua,pages:results.length,search:true,merchantRequests:0,results}));
}
module.exports={BASE,qaUrl,snapshot,runSuite,delay};
