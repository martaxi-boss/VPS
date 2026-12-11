'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs/promises');
const BASE='https://www.lowcost-europa.eu';
const delay=ms=>new Promise(r=>setTimeout(r,ms));
function snapshot(){
  const q=s=>document.querySelector(s),all=s=>[...document.querySelectorAll(s)];
  const root=document.documentElement;
  return {url:location.href,title:document.title,heading:q('main h1')?.innerText||'',
    headings:all('main h1').length,main:!!q('main#conteudo'),body:q('main')?.innerText?.slice(0,400)||'',
    viewport:root.clientWidth,scrollWidth:root.scrollWidth,ua:navigator.userAgent,lang:root.lang,
    logo:q('.brand-logo')?.naturalWidth||0,canonical:q('link[rel="canonical"]')?.href||'',
    css:all('link[rel="stylesheet"]').some(el=>!!el.sheet),
    robots:q('meta[name="robots"]')?.content||'',
    families:all('.product-card').length,offers:all('[data-offer-card]').length,
    search:!!q('input[name="q"]'),menu:!!q('.nav-menu summary'),related:all('nav.related-families-nav a').length,
    links:all('a[href^="/go/"]').map(a=>({href:a.getAttribute('href'),rel:a.rel,target:a.target})),
    images:all('img[data-product-image]').slice(0,(location.pathname.startsWith('/products/')||['/','/pt/','/es/'].includes(location.pathname))?Infinity:3).map(i=>({offer:i.closest('[data-offer-card]')?.getAttribute('data-offer-id')||null,host:new URL(i.src,location.href).hostname,https:i.src.startsWith('https:'),complete:i.complete,width:i.naturalWidth,height:i.naturalHeight,hidden:i.hidden,loading:i.loading,
      fallback:!!i.parentElement.querySelector('[data-image-fallback]:not([hidden])')}))};
}
async function inventory(){
  const [xml,txt]=await Promise.all(['/sitemap.xml','/sitemap.txt'].map(async path=>{
    const r=await fetch(BASE+path,{signal:AbortSignal.timeout(30000)});
    assert.equal(r.status,200,path);return r.text();
  }));
  const urls=[...xml.matchAll(/<loc>([^<]+)<\/loc>/g)].map(m=>m[1]);
  assert.ok(urls.length>=23&&urls.length<=80,'Unexpected sitemap size: '+urls.length);
  assert.deepEqual(urls,txt.trim().split(/\r?\n/),'Sitemap XML/TXT mismatch');
  assert.equal(new Set(urls).size,urls.length,'Repeated URLs');
  for(const u of urls){const p=new URL(u);assert.equal(p.origin,BASE);assert.ok(!p.search&&!p.hash);assert.match(p.pathname,/^\/(?:(?:pt|es)\/)?(?:products\/[a-z0-9-]+\/)?$|^\/(?:como-funciona|afiliados|privacidade|termos|contacto)\/$/);}
  const paths=urls.map(u=>new URL(u).pathname);
  for(const p of ['/','/pt/','/es/','/products/hifu/','/pt/products/hifu/','/es/products/hifu/'])assert.ok(paths.includes(p),'Missing public route '+p);
  return paths;
}
function verifyPage(s,path,mobile){
  const u=new URL(s.url);
  assert.equal(u.origin,BASE,'Canonical HTTPS origin');
  assert.equal(u.pathname,new URL(path,BASE).pathname,'Unexpected redirect');
  assert.ok(s.title&&s.heading&&s.body&&s.main&&s.headings===1,'Empty content or invalid page');
  assert.ok(s.css&&s.logo>0,'Missing CSS or brand logo');
  assert.doesNotMatch(s.body,/Internal Server Error|Application error:|Safari cannot open the page/i);
  assert.ok(s.scrollWidth-s.viewport<=12,'Horizontal overflow '+(s.scrollWidth-s.viewport));
  if(mobile)assert.ok(s.viewport<=650,'Mobile viewport not applied '+s.viewport);
  if(path.startsWith('/pesquisar/')){
    assert.match(s.robots,/noindex/i);assert.ok(s.search);
    if(path.includes('q=HIFU'))assert.ok(s.offers>0,'No HIFU search results');
  }else{
    assert.equal(s.canonical,BASE+path);assert.match(s.robots,/index,\s*follow/i);
  }
  if(path.startsWith('/es/'))assert.equal(s.lang,'es');
  if(path.startsWith('/pt/'))assert.equal(s.lang,'pt-pt');
  if(['/','/pt/','/es/'].includes(path)){assert.ok(s.families>=5,'Missing categories');assert.ok(s.search&&s.menu);}
  if(path.includes('/products/')){
    assert.ok(s.offers>0,'Empty category: '+path);
    assert.ok(s.related>=4,'Missing related categories');
    assert.ok(s.links.length>0,'Missing AliExpress purchase buttons');
  }
  for(const a of s.links){assert.match(a.href,/^\/go\/\d+\/$/);assert.match(a.rel,/\bsponsored\b/);assert.match(a.rel,/\bnoopener\b/);assert.equal(a.target,'_blank');}
  for(const i of s.images){
    assert.ok(i.https,'Insecure supplier image');
    if(i.complete&&!i.width)assert.ok(i.fallback,'Broken supplier image without fallback');
  }
}
async function runSuite(driver,{mobile=false,label}){
  let results=[],warnings=[],errors=[],links=new Set(),ua='';
  await fs.mkdir('qa-evidence',{recursive:true});
  async function visit(path){
    const start=Date.now();
    const status=await driver.open(BASE+path);
    assert.equal(status,200,'HTTP '+path+': '+status);
    let s;
    for(let i=0;i<30;i++){
      s=await driver.snapshot();
      if(s.heading&&s.body&&s.logo>0&&s.css)break;
      await delay(400);
    }
    await driver.photoSample(path);
    s=await driver.snapshot();
    await driver.screenshot(path.replace(/[^a-z0-9]+/gi,'-').replace(/^-|-$/g,'')||'home');
    verifyPage(s,path,mobile);ua=s.ua;
    for(const a of s.links)links.add(a.href);
    const photos=s.images;
    for(const img of photos){
      if(!img.complete||!img.width||!img.height||img.hidden||img.fallback){
        const issue={path,offer:img.offer,host:img.host,kind:img.complete?'supplier image failed or hidden':'supplier image incomplete after full wait',fallback:img.fallback,complete:img.complete,width:img.width,height:img.height,loading:img.loading,hidden:img.hidden};
        warnings.push(issue);
        errors.push({path,message:JSON.stringify(issue)});
        console.error('LOWCOST_PHOTO_FAIL='+JSON.stringify(issue));
      }
    }
    if(path.startsWith('/products/'))assert.equal(photos.length,s.offers,'Every product must have a checked photo');
    const item={path,http:status,heading:s.heading,viewport:s.viewport,scrollWidth:s.scrollWidth,offers:s.offers,links:s.links.length,photos,ms:Date.now()-start};
    results.push(item);console.log('LOWCOST_PAGE_PASS='+JSON.stringify(item));
  }
  const paths=await inventory();
  for(const path of paths){
    try{await visit(path)}catch(e){errors.push({path,message:e.message});console.error('LOWCOST_PAGE_FAIL='+JSON.stringify(errors.at(-1)));}
  }
  for(const path of ['/pesquisar/?q=HIFU','/pesquisar/?q=qa-sem-resultados-999999999999']){
    try{await visit(path)}catch(e){errors.push({path,message:e.message});console.error('LOWCOST_PAGE_FAIL='+JSON.stringify(errors.at(-1)));}
  }
  try{
    await driver.open(BASE+'/');
    if(mobile)await driver.menuTest();
    await driver.searchTest();
    console.log('LOWCOST_SEARCH_AND_NAVIGATION=PASS');
  }catch(e){errors.push({path:'search/menu',message:e.message});}
  // HEAD only; Django records clicks for GET. Never follow an affiliate redirect.
  let checked=0;
  try{
    assert.ok(links.size>0,'No purchase links were found');
    for(const path of [...links].slice(0,8)){
      const r=await fetch(BASE+path,{method:'HEAD',redirect:'manual',signal:AbortSignal.timeout(30000)});
      assert.equal(r.status,302,'Purchase route '+path);
      const u=new URL(r.headers.get('location')||'');
      assert.equal(u.protocol,'https:');
      assert.ok(u.hostname==='aliexpress.com'||u.hostname.endsWith('.aliexpress.com'),'Unexpected merchant domain: '+u.hostname);
      assert.match(r.headers.get('cache-control')||'',/private/i);
      assert.match(r.headers.get('x-robots-tag')||'',/noindex/i);
      checked++;
    }
    console.log('LOWCOST_AFFILIATE_HEAD=PASS '+checked+' redirects; no GET clicks');
  }catch(e){errors.push({path:'purchase HEAD',message:e.message});}
  const report={platform:label,ua,sitemapPages:paths.length,passed:results.length,failed:errors.length,headRedirects:checked,merchantRequests:0,canonicalProductPhotos:results.filter(x=>x.path.startsWith('/products/')).reduce((n,x)=>n+x.photos.length,0),results,warnings,errors};
  await fs.writeFile('qa-evidence/result.json',JSON.stringify(report,null,2));
  console.log('LOWCOST_COMPATIBILITY_RESULT='+JSON.stringify({platform:label,passed:results.length,failed:errors.length,warnings:warnings.length,canonicalProductPhotos:report.canonicalProductPhotos,headRedirects:checked}));
  assert.deepEqual(errors,[],'Public compatibility failures');
  console.log('LOWCOST_COMPATIBILITY_PASS='+label);
}
module.exports={BASE,snapshot,runSuite,delay};
