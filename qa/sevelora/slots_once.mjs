// One input to the installed selector. Only aggregate evidence and a bounded
// shortlist go to the private review envelope. No catalogue or service writes.
import {readFile} from 'node:fs/promises';
import {createHash} from 'node:crypto';
import {pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
const pinned={
 'sync-vivelavita.mjs':'142057f7f39fea26ba87973c07e822e8b4d45e2f',
 'check-vivelavita-health.mjs':'3bbb3535234ff3569be2ea25260c1e69b342989e',
 'parse-csv.mjs':'597e165a18aa2fba50ddf3a17c576308fb4fbbab',
 'vivelavita-selection-policy.mjs':'a20be267a0a30f51ac59aec06f00df7693106b60',
 'vivelavita-selection.json':'def13cbbaf0a2431f4f30ec17d25732ea18658ea'};
const sourceHash='d1b486c3547157da5eddbe44eee2558810e2ea9f87469c0e52b872f39a779e07';
const need=(v)=>{if(!v)throw Error('refused')};
const live=process.argv[2]==='--live-once';
const base=live?'/srv/projects/Sexshop':resolve(process.argv[2]);
const read=async n=>readFile(base+'/scripts/'+n);
const load=n=>import(pathToFileURL(base+'/scripts/'+n));
for(const [n,pin] of Object.entries(pinned)){
 const b=await read(n);need(createHash('sha1').update('blob '+b.length+'\0').update(b).digest('hex')===pin);
}
const {normalizeVivelavita}=await load('sync-vivelavita.mjs');
const {productOnHold,slots,approvedCategory}=await load('vivelavita-selection-policy.mjs');
const {parseCsv}=await load('parse-csv.mjs');
const {catalogHealth}=await load('check-vivelavita-health.mjs');
const clean=s=>String(s||'').replace(/<[^>]*>/g,' ').replace(/&nbsp;/gi,' ').replace(/&amp;/gi,'&').replace(/&quot;/gi,'"').replace(/&#39;/g,"'").replace(/\s+/g,' ').trim();
function audit(previous,rows){
 const old=new Map(previous.products.map(p=>[p.id,p]));
 need(old.size===298&&previous.missingByCategory.casais===2);
 let allocation;
 const next=normalizeVivelavita(rows,new Date(),previous,r=>{allocation=r;});
 catalogHealth(next);
 const selected=next.products.filter(p=>!old.has(p.id)&&p.categories[0]==='casais');
 const current=new Set(next.products.map(p=>p.id));
 const lost=previous.products.filter(p=>!current.has(p.id));
 const review=[],paths=new Map();
 for(const row of rows){
   if(row.availability!=='in stock'||old.has(row.id)||current.has(row.id)||slots.has(row.id))continue;
   const path=row.product_type;
   if(!path.startsWith('Casais > ')||approvedCategory(path))continue;
   const name=clean(row.title),description=clean(row.description),brand=clean(row.brand);
   if(!name||!description||!brand||productOnHold(row.id,description)||name.length>500||description.length>12000)continue;
   if(!/jogos|vibradores|kit de brinquedos|para dar prazer|para casal/i.test(path)||/bdsm|an[ée]is|anal|feromonas|massagem|lubrificante|preservativo/i.test(path))continue;
   paths.set(path,(paths.get(path)||0)+1);
   // No automatic classification. At most two examples per path, ten in total.
   if(review.length<10&&paths.get(path)<=2)review.push({id:row.id,name,description,brand,sourceCategory:path,
     affiliateUrl:row.link,image:row.image_link,price:Number(row.sale_price||row.price),currency:row.currency,inStock:true});
 }
 return {sourceHash,at:next.updatedAt,availableRows:rows.length,retained:old.size-lost.length,
   existingCasaisLost:lost.filter(p=>p.categories[0]==='casais').length,
   shortfall:allocation.eligibleShortfallByCategory.casais??0,
   allocationGap:allocation.unfilledDespiteSupplyByCategory.casais??0,
   reasons:allocation.vacantOriginalsByCategory.casais??{},
   selected:selected.slice(0,2),unclassified:[...paths].slice(0,30),review};
}
if(live){
 const source=base+'/data/vivelavita-catalog.json';
 const raw=await readFile(source);
 need(createHash('sha256').update(raw).digest('hex')===sourceHash);
 const previous=JSON.parse(raw);catalogHealth(previous);
 need(previous.products.length===298&&previous.missingByCategory.casais===2);
 const u=new URL((await readFile(base+'/.private/vivelavita-feed-url','utf8')).trim());
 need(u.protocol==='https:'&&u.hostname==='www.vivelavita.com'&&!u.username&&!u.password&&!u.port&&
  u.pathname==='/modulos/afiliados/feed.php'&&u.searchParams.get('k')&&u.searchParams.get('idioma')==='pt'&&u.searchParams.get('top')==='2000');
 const r=await fetch(u,{redirect:'error',signal:AbortSignal.timeout(90000)});need(r.ok);
 const chunks=[];let total=0;
 for await(const b of r.body){total+=b.length;need(total<=12000000);chunks.push(b)}
 const result=audit(previous,parseCsv(Buffer.concat(chunks).toString('utf8')));
 need(raw.equals(await readFile(source)));
 process.stdout.write(JSON.stringify(result));
}else{
 const {fixtureRows}=await load('vivelavita-fixture.mjs');
 const rows=fixtureRows(),out=rows.filter(p=>p.product_type.endsWith('Vibradores para casais')).slice(0,2);
 const gone=rows.map(r=>out.includes(r)?{...r,availability:'out of stock'}:r);
 const prior=normalizeVivelavita(gone);
 const next=audit(prior,rows),empty=audit(prior,gone);
 need(next.selected.length===2&&next.shortfall===0&&next.retained===298);
 need(empty.selected.length===0&&empty.shortfall===2&&empty.reasons.outOfStock===2);
 const unknown={...out[0],id:'99110099',product_type:'Casais > Para dar prazer > Kit de brinquedos'};
 const report=audit(prior,[...gone,unknown]);
 need(report.shortfall===2&&report.review.length===1&&report.selected.length===0);
 need(!audit(prior,[...gone,{...unknown,description:'Proibida a venda online.'}]).review.length);
 console.log('SLOTS_OFFLINE_PASS');
}
