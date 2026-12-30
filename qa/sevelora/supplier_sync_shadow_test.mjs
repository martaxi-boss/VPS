// Same naturally fetched input rehearsal; all rows are fictitious.
import assert from 'node:assert/strict';
import {resolve,join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {mkdtempSync,writeFileSync,readFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {performance} from 'node:perf_hooks';
import {compareSameInput,runShadow,boundedChild,safeReceipt,verifyPinned,BASE,CANDIDATE} from './supplier_sync_shadow_compare.mjs';

const baseRoot=resolve(process.argv[2]),candidateRoot=resolve(process.argv[3]);
assert.equal(BASE,'8730d482994445b95c41a9851dc73a140ffbcb80');
assert.equal(CANDIDATE,'8d51fc8910c1f533ef57cc1f80aaf2f7f6057163');
const b=verifyPinned(baseRoot,'base'),c=verifyPinned(candidateRoot,'candidate');
const {normalizeVivelavita:baseSelect}=await import(pathToFileURL(join(b,'sync-vivelavita.mjs')));
const {normalizeVivelavita:candidateSelect}=await import(pathToFileURL(join(c,'sync-vivelavita.mjs')));
const policy=await import(pathToFileURL(join(b,'vivelavita-selection-policy.mjs')));
const {catalogHealth}=await import(pathToFileURL(join(b,'check-vivelavita-health.mjs')));
const {fixtureRows}=await import(pathToFileURL(join(b,'vivelavita-fixture.mjs')));
globalThis.fetch=()=>{throw Error('fixture network forbidden');};
const rows=fixtureRows().map(r=>({...r,title:'Fictional private sentinel',description:'Fictional private sentinel 20 cm.',brand:'Marca'}));
const related=rows.filter(r=>policy.slots.get(r.id)?.category==='casais'&&r.product_type.endsWith('Vibradores para casais'));
assert.ok(related.length>=4);
const [d1,d2,v1,v2]=related;
const extras=[{...d1,id:'99912391'},{...d2,id:'99912392'}];
const feed=(off)=>[...rows,...extras].map(r=>({...r,availability:off.includes(r.id)?'out of stock':'in stock'}));
const firstDate=new Date('2026-01-01T00:00:01.000Z'), stamp='2026-01-02T00:00:01.000Z';
const prior=baseSelect(feed([d1.id,d2.id]),firstDate,null);
assert.equal(prior.products.length,300);
assert.ok(prior.products.some(p=>p.id===extras[0].id)&&prior.products.some(p=>p.id===extras[1].id));
const args={baseRoot,candidateRoot,elapsedMS:200};
const context={baseSelect,candidateSelect,policy,catalogHealth};
function payload(off){
  const next=feed(off);
  return {rows:next,previous:prior,stamp,authoritative:baseSelect(next,new Date(stamp),prior)};
}
function evaluate(off,wantBase,wantCandidate,shortfall,baseGap,candidateGap){
  const input=payload(off),original=structuredClone(input);
  const out=runShadow(input,args);
  assert.deepEqual(input,original);
  assert.equal(out.state,'compared',JSON.stringify(out));
  assert.equal(out.baseline_products,wantBase);assert.equal(out.candidate_products,wantCandidate);
  assert.equal(out.unchanged_products,wantBase);assert.ok(out.unchanged_slots<=wantBase);
  const cat=out.by_category.casais;
  assert.equal(cat.baselineMissing,300-wantBase);assert.equal(cat.candidateMissing,300-wantCandidate);
  assert.equal(cat.eligibleShortfall,shortfall);assert.equal(cat.baselineAllocationGap,baseGap);assert.equal(cat.candidateAllocationGap,candidateGap);
  assert.ok(!JSON.stringify(out).includes('Fictional private sentinel'));
  assert.ok(!JSON.stringify(out).includes(d1.id));
  assert.deepEqual(safeReceipt(out),out);
  for(const [k,v] of Object.entries(out.by_category))if(k!=='casais')assert.equal(v.baselineMissing+v.candidateMissing,0);
  return out;
}
const restored=evaluate([v1.id,v2.id],298,300,0,2,0);
evaluate([v1.id,v2.id,d1.id],298,299,1,1,0);
evaluate([v1.id,v2.id,d1.id,d2.id],298,298,2,0,0);
const full=evaluate([],300,300,0,0,0);assert.equal(full.unchanged_slots,300);
for(const reason of ['notInThisFeed','onHold']){
  const missing=new Set([v1.id,v2.id]);
  let sameRows=feed([d1.id,d2.id]);
  if(reason==='notInThisFeed')sameRows=sameRows.filter(r=>!missing.has(r.id));
  else sameRows=sameRows.map(r=>missing.has(r.id)?{...r,description:'A venda deste produto é proibida em qualquer canal de comércio eletrônico.'}:r);
  const x={rows:sameRows,previous:prior,stamp,authoritative:baseSelect(sameRows,new Date(stamp),prior)};
  const result=runShadow(x,args);assert.equal(result.state,'compared',JSON.stringify(result));
  assert.equal(result.baseline_products,298);assert.equal(result.candidate_products,298);
  assert.equal(result.by_category.casais.eligibleShortfall,2);
  assert.equal(result.by_category.casais.candidateVacantReasons[reason],2);
}
console.log('SYNTHETIC_SELECTOR_SHADOW=PASS 298->300, 298->299, 298->298 supply shortfall, full catalogue unchanged');
const input=payload([v1.id,v2.id]);
let invoked=false;
const drift=structuredClone(input);drift.authoritative.products[0].name='changed authoritative fact';
assert.deepEqual(compareSameInput(drift,{...context,candidateSelect:()=>{invoked=true;throw Error('must not run');}}),
  {state:'inconclusive',reason:'baseline_not_authoritative'});
assert.equal(invoked,false);
const unavailable=compareSameInput(input,{...context,candidateSelect:()=>{throw Error('Fictional private sentinel');}});
assert.deepEqual(unavailable,{state:'inconclusive',reason:'candidate_unavailable'});
const copy=structuredClone(input);
assert.deepEqual(compareSameInput(input,{...context,candidateSelect:(r,now,p,observe)=>{
  r[0].title='mutated';return candidateSelect(r,now,p,observe);
}}),{state:'inconclusive',reason:'candidate_mutated_input'});
assert.deepEqual(input,copy);
const badSelectors=[
  (result)=>{result.products[0]=result.products[1];}, // duplicate product and slot
  (result)=>{result.products[0].categories=['casais'];}, // wrong approved category
  (result)=>{result.products[0].description='A venda deste produto é proibida em qualquer canal de comércio eletrônico.';},
  (result)=>{result.products[0].id='99900088';}, // not in source
  (result)=>{result.products[0].price+=1;} // changed payload of a shared product
];
const keys=['duplicateIds','invalidPolicy','held','notEligible','changedSharedPayload'];
badSelectors.forEach((fault,i)=>{
  const out=compareSameInput(input,{...context,candidateSelect:(r,now,p,observe)=>{
    const result=candidateSelect(r,now,p,observe);fault(result);return result;
  }});
  assert.equal(out.state,'rejected');assert.ok(out.violations[keys[i]]>0,JSON.stringify(out));
  assert.deepEqual(input,copy);assert.deepEqual(safeReceipt(out),out);
});
const forged=structuredClone(restored);forged.by_category.casais.secret='Fictional private sentinel';
assert.deepEqual(safeReceipt(forged),{state:'inconclusive',reason:'invalid_child_receipt'});
const wrongPin=runShadow(input,{...args,candidateRoot:baseRoot});
assert.deepEqual(wrongPin,{state:'inconclusive',reason:'pin_mismatch'});
assert.deepEqual(runShadow(input,{...args,elapsedMS:100001}),{state:'inconclusive',reason:'insufficient_budget'});
// Baseline already saved, and a timed-out/failed/unexpected child can neither
// overwrite it nor have arbitrary output relayed. This uses a real process.
const temp=mkdtempSync(join(tmpdir(),'synthetic-shadow-'));
try{
  const path=join(temp,'authoritative.json');
  writeFileSync(path,JSON.stringify(input.authoritative));const before=readFileSync(path);
  const begin=performance.now();
  assert.deepEqual(boundedChild(['-e','setTimeout(()=>{},60000)'],'',100),{state:'inconclusive',reason:'child_failed_or_timeout'});
  assert.ok(performance.now()-begin<5000);
  assert.deepEqual(boundedChild(['-e','throw Error("Fictional private sentinel")'],'',1000),{state:'inconclusive',reason:'child_failed_or_timeout'});
  assert.deepEqual(boundedChild(['-e','console.log("Fictional private sentinel")'],'',1000),{state:'inconclusive',reason:'invalid_child_receipt'});
  // The actual Node permission mode denies filesystem writes to the
  // disposable authority, even when the path is supplied as a fixture.
  assert.deepEqual(boundedChild(['--permission','-e','require("fs").writeFileSync(process.argv[1],"overwrite")',path],'',1000),
    {state:'inconclusive',reason:'child_failed_or_timeout'});
  assert.deepEqual(boundedChild(['--permission','-e','console.log(require("fs").readFileSync(process.argv[1],"utf8"))',path],'',1000),
    {state:'inconclusive',reason:'child_failed_or_timeout'});
  assert.deepEqual(readFileSync(path),before);
}finally{rmSync(temp,{recursive:true,force:true});}
console.log('SYNTHETIC_SELECTOR_SHADOW_FAILURES=PASS baseline equivalence, policy, privacy, mutation, pin, time budget, timeout and authoritative bytes preserved');
