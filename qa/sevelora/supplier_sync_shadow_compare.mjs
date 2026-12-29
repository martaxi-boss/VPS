// Offline same-input selector rehearsal. No production caller is installed.
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {lstatSync,readFileSync,realpathSync} from 'node:fs';
import {dirname,join,resolve} from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {isDeepStrictEqual as same} from 'node:util';

const SELF=fileURLToPath(import.meta.url);
export const BASE='8730d482994445b95c41a9851dc73a140ffbcb80';
export const CANDIDATE='8d51fc8910c1f533ef57cc1f80aaf2f7f6057163';
export const CATEGORIES=['anal','aneis','bem-estar','casais','estimuladores','feromonas','lingerie','massagem','masturbadores'];
const COMMON={
  'check-vivelavita-health.mjs':'d30b2a5ccfd26e6df05dc344cc3d122e0271a1fc38364cefee643779016f5b23',
  'parse-csv.mjs':'4e7c8eeca6aade49b9a41b854368ae5a277835b4873b1ac9b55670e890284d2a',
  'vivelavita-selection-policy.mjs':'9320fe73fc22b97e94a2a30d72a2fe01fc72b1931a300692946354aae4f2ed65',
  'vivelavita-selection.json':'6c72c64818fdc465a29728c066c56d7d7c937edf7866f8ab27a0f37529f77c52'
};
const SELECTOR={
  base:'94f155747192f74f162bd617ea67c14aa221df9d7e7a5e174b875f48e6fb7bb4',
  candidate:'f1465b2c1099469f0dd621270eea4adc811430e5d8e755d023107f9c48c19b3d'
};
const VIOLATIONS=['duplicateIds','duplicateSlots','invalidPolicy','notEligible','sourceCategoryMismatch','held','notInStock','changedSharedPayload','lostBaselineProducts'];
const REASONS=['notInThisFeed','outOfStock','onHold','eligibleNotAllocated'];
const MAX_INPUT=48*1024*1024, MAX_OUTPUT=32*1024;
const zero=keys=>Object.fromEntries(keys.map(k=>[k,0]));
const failure=reason=>({state:'inconclusive',reason});
const rejected=(reason,violations)=>({state:'rejected',reason,violations});
const count=(n,max=300)=>Number.isInteger(n)&&n>=0&&n<=max;
const exact=(x,keys)=>x&&typeof x==='object'&&!Array.isArray(x)&&same(Object.keys(x).sort(),[...keys].sort());
const stampOK=s=>typeof s==='string'&&/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(s)&&Number.isFinite(Date.parse(s))&&new Date(s).toISOString()===s;
const clone=x=>structuredClone(x);
const clean=s=>String(s||'').replace(/<[^>]*>/g,' ').replace(/&nbsp;/gi,' ').replace(/&amp;/gi,'&').replace(/&quot;/gi,'"').replace(/&#39;/g,"'").replace(/\s+/g,' ').trim();
const immutableProduct=p=>{const {selectionSlot,...product}=p;return product;};

export function verifyPinned(root,kind){
  const dir=resolve(root,'scripts');
  if(realpathSync(dir)!==dir)throw Error('pin_mismatch');
  for(const [name,want] of Object.entries({...COMMON,'sync-vivelavita.mjs':SELECTOR[kind]})){
    const path=join(dir,name);
    if(realpathSync(path)!==path||!lstatSync(path).isFile()||
      createHash('sha256').update(readFileSync(path)).digest('hex')!==want)throw Error('pin_mismatch');
  }
  return dir;
}

function sourceEligibility(rows,policy){
  const byId=new Map(), eligible=new Map(), counts=zero(CATEGORIES), quota=zero(CATEGORIES);
  for(const slot of policy.slots.values()){
    if(!CATEGORIES.includes(slot.category))throw Error('unsupported_policy');
    quota[slot.category]++;
  }
  if(Object.values(quota).reduce((a,b)=>a+b,0)!==300)throw Error('unsupported_policy');
  // The baseline normalizer already validates every row's ID, price and URL.
  // This separately counts the shared reviewed eligibility rule, not all stock
  // in the merchant's catalogue. Never infer that a missing row was delisted.
  for(const r of rows){
    if(byId.has(r.id))throw Error('duplicate_source_id');
    byId.set(r.id,r);
    if(r.availability!=='in stock'||policy.productOnHold(r.id,clean(r.description)))continue;
    const slot=policy.slots.get(r.id);
    const category=slot?.category??policy.approvedCategory(r.product_type);
    if(!category||!clean(r.title)||!clean(r.brand)||!clean(r.description))continue;
    if(!CATEGORIES.includes(category)||slot&&slot.source_category!==r.product_type)throw Error('unsupported_policy');
    eligible.set(r.id,{category,sourceCategory:r.product_type});counts[category]++;
  }
  return {byId,eligible,counts,quota};
}

function inspectOutput(catalog,source,policy){
  if(!catalog||!Array.isArray(catalog.products)||catalog.products.length>300)throw Error('invalid_catalogue');
  const v=zero(VIOLATIONS),ids=new Set(),slots=new Set(),chosen=zero(CATEGORIES),byId=new Map();
  for(const p of catalog.products){
    if(!p||typeof p.id!=='string')throw Error('invalid_catalogue');
    if(ids.has(p.id))v.duplicateIds++;
    ids.add(p.id);byId.set(p.id,p);
    const slot=policy.slotForProduct(p);
    if(!slot)v.invalidPolicy++;
    else {
      if(slots.has(slot.id))v.duplicateSlots++;
      else chosen[slot.category]++;
      slots.add(slot.id);
    }
    const e=source.eligible.get(p.id);
    if(!e)v.notEligible++;
    else if(e.sourceCategory!==p.sourceCategory||e.category!==p.categories?.[0])v.sourceCategoryMismatch++;
    const r=source.byId.get(p.id);
    if(policy.productOnHold(p.id,p.description)||r&&policy.productOnHold(r.id,clean(r.description)))v.held++;
    if(p.inStock!==true||r?.availability!=='in stock')v.notInStock++;
  }
  const vacantReasons=Object.fromEntries(CATEGORIES.map(c=>[c,zero(REASONS)]));
  for(const slot of policy.slots.values()){
    if(slots.has(slot.id))continue;
    const row=source.byId.get(slot.id);
    const reason=!row?'notInThisFeed':row.availability!=='in stock'?'outOfStock':
      policy.productOnHold(row.id,clean(row.description))?'onHold':'eligibleNotAllocated';
    vacantReasons[slot.category][reason]++;
  }
  return {v,chosen,byId,vacantReasons};
}

const sum=o=>Object.values(o).reduce((a,b)=>a+b,0);

export function compareSameInput(input,{baseSelect,candidateSelect,policy,catalogHealth}){
  let base,baseline,source;
  try {
    if(!exact(input,['rows','previous','stamp','authoritative'])||!Array.isArray(input.rows)
      ||input.rows.length<300||input.rows.length>2000||!stampOK(input.stamp))return failure('invalid_input');
    const beforeRows=clone(input.rows),beforePrior=clone(input.previous);
    base=baseSelect(beforeRows,new Date(input.stamp),beforePrior);
    if(!same(beforeRows,input.rows)||!same(beforePrior,input.previous)||!same(base,input.authoritative))
      return failure('baseline_not_authoritative');
    catalogHealth(base,Date.parse(input.stamp));
    source=sourceEligibility(input.rows,policy);baseline=inspectOutput(base,source,policy);
    if(sum(baseline.v))return failure('baseline_policy');
  }catch{return failure('baseline_unavailable');}
  try {
    // Candidate never receives the authoritative object or original inputs.
    const r=clone(input.rows),p=clone(input.previous);
    let allocation,observations=0;
    const proposal=candidateSelect(r,new Date(input.stamp),p,x=>{observations++;allocation=x;});
    if(!same(r,input.rows)||!same(p,input.previous))return failure('candidate_mutated_input');
    const candidate=inspectOutput(proposal,source,policy);
    let retained=0,sameSlots=0;
    for(const [id,old] of baseline.byId){
      const next=candidate.byId.get(id);
      if(!next){candidate.v.lostBaselineProducts++;continue;}
      retained++;
      if(!same(immutableProduct(old),immutableProduct(next)))candidate.v.changedSharedPayload++;
      if(old.selectionSlot===next.selectionSlot)sameSlots++;
    }
    if(sum(candidate.v))return rejected('candidate_policy',candidate.v);
    try{catalogHealth(proposal,Date.parse(input.stamp));}catch{return rejected('candidate_health',candidate.v);}
    if(proposal.updatedAt!==input.stamp||observations!==1||!allocation||
       proposal.products.length-base.products.length!==allocation.filledByReturningOriginal)
      return failure('comparison_receipt_mismatch');
    const byCategory={};
    for(const category of CATEGORIES){
      const quota=source.quota[category],eligible=source.counts[category];
      const baselineMissing=quota-baseline.chosen[category],candidateMissing=quota-candidate.chosen[category];
      const shortfall=Math.max(0,quota-eligible),baseGap=baselineMissing-shortfall,candidateGap=candidateMissing-shortfall;
      if(baseGap<0||candidateGap<0||sum(baseline.vacantReasons[category])!==baselineMissing||
         sum(candidate.vacantReasons[category])!==candidateMissing||
         shortfall!==(allocation.eligibleShortfallByCategory?.[category]??0)||
         candidateGap!==(allocation.unfilledDespiteSupplyByCategory?.[category]??0)||
         !same(Object.fromEntries(Object.entries(candidate.vacantReasons[category]).filter(([,n])=>n>0)),
           allocation.vacantOriginalsByCategory?.[category]??{}))
        return failure('comparison_receipt_mismatch');
      byCategory[category]={quota,eligible,baselineFilled:baseline.chosen[category],candidateFilled:candidate.chosen[category],
        baselineMissing,candidateMissing,eligibleShortfall:shortfall,baselineAllocationGap:baseGap,candidateAllocationGap:candidateGap,
        baselineVacantReasons:baseline.vacantReasons[category],candidateVacantReasons:candidate.vacantReasons[category]};
    }
    return {state:'compared',snapshot_utc:input.stamp,input_rows:input.rows.length,
      previous_products:input.previous?.products?.length??0,baseline_products:base.products.length,candidate_products:proposal.products.length,
      unchanged_products:retained,unchanged_slots:sameSlots,violations:candidate.v,by_category:byCategory};
  }catch{return failure('candidate_unavailable');}
}

// Never relay arbitrary child stdout or stderr. Only this fixed aggregate
// schema is accepted; exceptions, paths, IDs and supplier text are discarded.
const FAILURE_REASONS=['invalid_input','baseline_not_authoritative','baseline_policy','baseline_unavailable',
  'candidate_mutated_input','comparison_receipt_mismatch','candidate_unavailable','pin_mismatch','input_bound',
  'insufficient_budget','child_failed_or_timeout','invalid_child_receipt'];
export function safeReceipt(r){
  if(r?.state==='inconclusive'&&exact(r,['state','reason'])&&FAILURE_REASONS.includes(r.reason))return r;
  const validV=v=>exact(v,VIOLATIONS)&&Object.values(v).every(n=>count(n));
  if(r?.state==='rejected'&&exact(r,['state','reason','violations'])&&['candidate_policy','candidate_health'].includes(r.reason)&&validV(r.violations))return r;
  if(r?.state!=='compared'||!exact(r,['state','snapshot_utc','input_rows','previous_products','baseline_products',
    'candidate_products','unchanged_products','unchanged_slots','violations','by_category'])||
    !stampOK(r.snapshot_utc)||!count(r.input_rows,2000)||r.input_rows<300||
    !['previous_products','baseline_products','candidate_products','unchanged_products','unchanged_slots'].every(k=>count(r[k]))||
    !validV(r.violations)||sum(r.violations)||!exact(r.by_category,CATEGORIES))return failure('invalid_child_receipt');
  const keys=['quota','eligible','baselineFilled','candidateFilled','baselineMissing','candidateMissing','eligibleShortfall',
    'baselineAllocationGap','candidateAllocationGap','baselineVacantReasons','candidateVacantReasons'];
  for(const v of Object.values(r.by_category)){
    if(!exact(v,keys)||!keys.slice(0,9).every(k=>count(v[k],k==='eligible'?2000:300))||
      !['baselineVacantReasons','candidateVacantReasons'].every(k=>exact(v[k],REASONS)&&Object.values(v[k]).every(n=>count(n))))
      return failure('invalid_child_receipt');
    if(v.baselineFilled+v.baselineMissing!==v.quota||v.candidateFilled+v.candidateMissing!==v.quota||
       v.eligibleShortfall!==Math.max(0,v.quota-v.eligible)||v.baselineMissing!==v.eligibleShortfall+v.baselineAllocationGap||
       v.candidateMissing!==v.eligibleShortfall+v.candidateAllocationGap||sum(v.baselineVacantReasons)!==v.baselineMissing||
       sum(v.candidateVacantReasons)!==v.candidateMissing)return failure('invalid_child_receipt');
  }
  const totals=k=>Object.values(r.by_category).reduce((n,v)=>n+v[k],0);
  if(totals('quota')!==300||totals('baselineFilled')!==r.baseline_products||totals('candidateFilled')!==r.candidate_products||
      r.unchanged_products!==r.baseline_products||r.unchanged_slots>r.unchanged_products||r.candidate_products<r.baseline_products)
    return failure('invalid_child_receipt');
  return r;
}

export function boundedChild(args,input,timeout){
  try{
    if(!count(timeout,2500)||timeout<1)return failure('insufficient_budget');
    if(typeof input!=='string'||Buffer.byteLength(input)>MAX_INPUT)return failure('input_bound');
    const result=spawnSync(process.execPath,args,{input,encoding:'utf8',timeout,killSignal:'SIGKILL',
      maxBuffer:MAX_OUTPUT,env:{LC_ALL:'C',TZ:'UTC'},stdio:['pipe','pipe','pipe']});
    if(result.error||result.status!==0)return failure('child_failed_or_timeout');
    try{return safeReceipt(JSON.parse(result.stdout));}catch{return failure('invalid_child_receipt');}
  }catch{return failure('child_failed_or_timeout');}
}

export function runShadow(input,{baseRoot,candidateRoot,elapsedMS,timeoutMS=2500}){
  // The eventual caller must already have validated+atomically committed the
  // normal production output. Skip if no conservative service-time margin.
  // No candidate output is ever returned as catalogue state.
  try{
    if(!Number.isFinite(elapsedMS)||elapsedMS<0||elapsedMS>100000||!count(timeoutMS,2500)||timeoutMS<1)
      return failure('insufficient_budget');
    const base=resolve(baseRoot),candidate=resolve(candidateRoot);
    const payload=JSON.stringify(input);
    return boundedChild(['--max-old-space-size=192','--permission',
      '--allow-fs-read='+dirname(SELF),'--allow-fs-read='+join(base,'scripts'),
      '--allow-fs-read='+join(candidate,'scripts'),SELF,'--child',base,candidate],payload,timeoutMS);
  }catch{return failure('invalid_input');}
}

async function child(){
  // Drain the already bounded private pipe first; a failed pin must not
  // cause EPIPE while the parent is still delivering an otherwise safe input.
  let input;
  try{
    const raw=readFileSync(0,'utf8');
    if(Buffer.byteLength(raw)>MAX_INPUT)return failure('input_bound');
    input=JSON.parse(raw);
  }catch{return failure('invalid_input');}
  try{
    const b=verifyPinned(process.argv[3],'base'),c=verifyPinned(process.argv[4],'candidate');
    // Known hash-pinned modules export pure normalization; their main/CLI
    // entry points are not called. This fail-closed fetch guard is additional
    // defense; a real adapter still requires OS-level no-network isolation.
    globalThis.fetch=()=>{throw Error('shadow_network_forbidden');};
    const base=await import(pathToFileURL(join(b,'sync-vivelavita.mjs')));
    const candidate=await import(pathToFileURL(join(c,'sync-vivelavita.mjs')));
    const policy=await import(pathToFileURL(join(b,'vivelavita-selection-policy.mjs')));
    const health=await import(pathToFileURL(join(b,'check-vivelavita-health.mjs')));
    return safeReceipt(compareSameInput(input,{baseSelect:base.normalizeVivelavita,candidateSelect:candidate.normalizeVivelavita,policy,catalogHealth:health.catalogHealth}));
  }catch{return failure('pin_mismatch');}
}
if(process.argv[1]&&resolve(process.argv[1])===SELF&&process.argv[2]==='--child')
  process.stdout.write(JSON.stringify(await child()));
