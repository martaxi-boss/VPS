#!/usr/bin/env python3
"""Offline integration rehearsal for midnight selection and translation.

Both components are real entry points; every product, approval and remote
translation response is synthetic. No network, service, production directories
or real credentials are used by the rehearsal.
"""
import argparse
import importlib.util
import json
from datetime import datetime
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"
sys.path.insert(0,str(SCRIPTS))
s = importlib.util.spec_from_file_location("sevelora_daily_rehearsal", SCRIPTS / "sevelora-google-daily.py")
daily = importlib.util.module_from_spec(s)
s.loader.exec_module(daily)
m = daily.m
check = unittest.TestCase()
NODE = """
import {fixtureRows} from './scripts/vivelavita-fixture.mjs';
import {normalizeVivelavita as select} from './scripts/sync-vivelavita.mjs';
import {slots} from './scripts/vivelavita-selection-policy.mjs';
import {catalogHealth} from './scripts/check-vivelavita-health.mjs';
import assert from 'node:assert/strict';
const rows=fixtureRows().map(r=>({...r,brand:'Marca',title:'Marca artigo',description:'Marca: medida 20 cm.'}));
const [donor,vacant]=rows.filter(r=>slots.get(r.id)?.category==='casais'&&r.product_type.endsWith('Vibradores para casais'));
const extra={...donor,id:'99999902'};
const changed=new Set(rows.filter(r=>![donor.id,vacant.id].includes(r.id)).slice(0,14).map(r=>r.id));
const span=(off,change)=>[...rows,extra].map(r=>({...r,availability:off.includes(r.id)?'out of stock':'in stock',
  description:change&&changed.has(r.id)?'Marca: medida 40 cm.':r.description}));
const days=[];const receipts=[];
for(const [i,[off,change]] of [[[donor.id],false],[[donor.id,vacant.id],true],[[vacant.id],true]].entries()){
  const when=new Date(Date.UTC(2026,0,i+1));
  const result=select(span(off,change),when,days.at(-1)??null,r=>receipts.push(r));
  catalogHealth(result,when.valueOf());days.push(result);
}
assert.deepEqual(days.map(d=>d.products.length),[300,299,300]);
assert.deepEqual(receipts[1].eligibleShortfallByCategory,{casais:1});
assert.deepEqual(receipts[1].vacantOriginalsByCategory,{casais:{outOfStock:1}});
assert.equal(receipts[2].filledByReturningOriginal,1);
assert.deepEqual(receipts[2].vacantOriginalsByCategory,{});
assert.equal(days[2].products.find(p=>p.id===extra.id).selectionSlot,vacant.id);
process.stdout.write(JSON.stringify({days,donor:donor.id,changed:[...changed]}));
"""


def fake_text(job):
    return "Marca item" if job["field"] == "name" else (
        "Marca: length 40 cm." if "40 cm" in job["text"] else "Marca: length 20 cm.")


def complete(cache, jobs):
    for batch in m.pilot.batches(jobs):
        m.pilot.apply_result(cache, batch, {"results":[{"id":j["id"], "text":fake_text(j)} for j in batch]})


def decisions(catalog, cache):
    # This is a fictitious review event in a disposable test, never a validator
    # or instruction for approving real candidates.
    items = []
    for p in catalog["products"]:
        for lang in m.pilot.LANGS:
            pair = m.candidate(p,cache,lang)
            items.append({"id":p["id"],"language":lang,"sourceHash":m.guard.source_hash(p),
                          "candidateHash":m.pair_hash(pair),"targetHash":m.pair_hash(pair),
                          "decision":"approved","reviewedFields":list(m.pilot.FIELDS)})
    return {"schema":1,"engine":m.ENGINE,"production_authorized":True,
            "reviewedBy":"fictional test fixture only","approvals":items}


def run(selector):
    fixtures = json.loads(subprocess.run(["node","--input-type=module","-e",NODE],
                          cwd=selector,check=True,capture_output=True,text=True).stdout)
    day1,day2,day3 = fixtures["days"]
    with tempfile.TemporaryDirectory() as temporary:
        root=Path(temporary); private=root/".private/google-localization";private.mkdir(parents=True)
        data=root/"data";(data/"localization").mkdir(parents=True)
        credentials=root/"fake-credentials";credentials.mkdir()
        (credentials/"google-url").write_text("fictional");(credentials/"google-secret").write_text("fictional")
        source=data/"vivelavita-catalog.json";out=data/"localization/vivelavita-catalog.json.translations.json"
        cache_path=private/"candidates.json";review=private/"review.json";queue=private/"review-queue.json"
        m.pilot.save(private/"activation.json",{"schema":1,"engine":m.ENGINE,"enabled":True})
        cache,jobs,_=m.pilot.make_plan(day1,{})
        complete(cache,jobs);m.pilot.save(cache_path,cache)
        initial=decisions(day1,cache);m.pilot.save(review,initial)
        m.pilot.save(out,m.build(day1,cache,initial,require_complete=True)[0])

        def refresh(catalog, expected_jobs, approved, pending):
            m.pilot.save(source,catalog);raw=source.read_bytes();observed=[]
            def fake(args):
                c,_=m.pilot.load_catalog(args.catalogue)
                planned,batch,_=m.pilot.make_plan(c,m.read(args.cache))
                observed.extend((j["pid"],j["lang"],j["field"]) for j in batch)
                complete(planned,batch);m.pilot.save(args.cache,planned)
            now=datetime.fromisoformat(catalog["updatedAt"].replace("Z","+00:00"))
            report=daily.refresh(root,credentials,invoke=fake,now=now)
            check.assertCountEqual(observed,expected_jobs);check.assertEqual(raw,source.read_bytes())
            check.assertEqual((report["approved_pairs"],report["pending_pairs"]),(approved,pending))
            q=m.read(queue);check.assertEqual(len(q["records"]),pending)
            check.assertEqual(sum(v["approved"] for v in q["counts"].values()),approved)
            return m.read(out)
        refresh(day1,[],1200,0)
        changed=set(fixtures["changed"])
        old=refresh(day2,[(pid,l,"description") for pid in changed for l in m.pilot.LANGS],1140,56)
        check.assertEqual({tuple(row) for row in old["reviewRequired"]},{(i,l) for i in changed for l in m.pilot.LANGS})
        baseline=(review.read_bytes(),out.read_bytes())
        m.pilot.save(review,decisions(day2,m.read(cache_path)))
        new=refresh(day2,[],1196,0)
        for pid,row in old["entries"].items():
            if pid not in changed:check.assertEqual(new["entries"][pid],row)
        # Reverting only the public file is not a lasting rollback. A frozen
        # subsequent refresh reconstructs the approved copy from the private one.
        out.write_bytes(baseline[1]);refresh(day2,[],1196,0)
        review.write_bytes(baseline[0]);out.write_bytes(baseline[1])
        check.assertEqual(refresh(day2,[],1140,56),old)
        m.pilot.save(review,decisions(day2,m.read(cache_path)))
        check.assertEqual(refresh(day2,[],1196,0),new)
        donor=fixtures["donor"]
        third=refresh(day3,[(donor,l,f) for l in m.pilot.LANGS for f in m.pilot.FIELDS],1196,4)
        check.assertEqual({tuple(row) for row in third["reviewRequired"]},{(donor,l) for l in m.pilot.LANGS})
        check.assertEqual(third["entries"][donor]["translations"],{})
        m.pilot.save(review,decisions(day3,m.read(cache_path)))
        full=refresh(day3,[],1200,0)
        check.assertEqual(set(full["entries"][donor]["translations"]),set(m.pilot.LANGS))
        check.assertEqual(refresh(day3,[],1200,0),full)
    print("SYNTHETIC_MIDNIGHT=300->299->300; 56 reviewed; matching rollback survives refresh; new four language candidates held until fixture review; replay no provider work")


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--selector",type=Path,required=True)
    run(p.parse_args().selector)
