#!/usr/bin/env python3
"""Offline integration rehearsal for midnight selection and translation.

Both components are real entry points; every product, approval and remote
translation response is synthetic. No network, service, production directories
or real credentials are used by the rehearsal.
"""
import argparse
import importlib.util
import json
from datetime import datetime, timedelta
from pathlib import Path
import subprocess
import copy
import sys
import tempfile
import unittest
from unittest.mock import patch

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
const original=select(rows,new Date(Date.UTC(2026,0,1)));
const exhausted=rows.filter(r=>slots.has(r.id)).slice(0,16);
const offIds=new Set(exhausted.map(r=>r.id));
const replacements=exhausted.map((r,i)=>({...r,id:String(99988000+i)}));
const bulk=select([...rows.map(r=>offIds.has(r.id)?{...r,availability:'out of stock'}:r),...replacements],
                 new Date(Date.UTC(2026,0,2)),original);
catalogHealth(bulk,Date.parse(bulk.updatedAt));
assert.equal(bulk.products.length,300);
assert.equal(bulk.products.filter(p=>!original.products.some(o=>o.id===p.id)).length,16);
process.stdout.write(JSON.stringify({days,donor:donor.id,changed:[...changed],original,bulk}));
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


def rehearsal_budget(initial, successor, scenario, expected_jobs, expected_pending):
    """Call the installed refresh and runner, mocking only remote responses.

    A successful provider item means it reached a *durable local* checkpoint.
    A transport failure may have executed remotely without an acknowledgement;
    those unknown jobs can be retried, but acknowledged jobs must never repeat.
    """
    with tempfile.TemporaryDirectory() as temporary:
        root=Path(temporary); private=root/".private/google-localization";private.mkdir(parents=True)
        data=root/"data";(data/"localization").mkdir(parents=True)
        credentials=root/"fake-credentials";credentials.mkdir()
        (credentials/"google-url").write_text("fictional");(credentials/"google-secret").write_text("fictional")
        source=data/"vivelavita-catalog.json";out=data/"localization/vivelavita-catalog.json.translations.json"
        cache_path=private/"candidates.json";review=private/"review.json";queue=private/"review-queue.json"
        m.pilot.save(private/"activation.json",{"schema":1,"engine":m.ENGINE,"enabled":True})
        cache,jobs,_=m.pilot.make_plan(initial,{})
        complete(cache,jobs);m.pilot.save(cache_path,cache)
        approved=decisions(initial,cache);m.pilot.save(review,approved)
        initial_overlay=m.build(initial,cache,approved,require_complete=True)[0];m.pilot.save(out,initial_overlay)
        m.pilot.save(source,successor)
        immutable_review=review.read_bytes()
        _,jobs,_=m.pilot.make_plan(successor,cache)
        check.assertEqual(len(jobs),expected_jobs)
        job_ids={j["id"] for j in jobs}
        acknowledged=set()
        affected={(j["pid"],j["lang"]) for j in jobs}
        check.assertEqual(len(affected),expected_pending)
        now=datetime.fromisoformat(successor["updatedAt"].replace("Z","+00:00"))

        def attempt(current, at, failure=None, expected_saved=0, expected_batch_calls=None):
            m.pilot.save(source,current)
            same_catalog=source.read_bytes()
            _,pending,_=m.pilot.make_plan(current,m.read(cache_path))
            before={j["id"] for j in pending}
            check.assertEqual(before,job_ids-acknowledged)
            raw_prefix=[j["id"] for j in pending[:120]]
            requested=[];saved=set();calls=0
            def fake_transport(url, secret, batch):
                nonlocal calls
                calls+=1
                check.assertEqual((url,secret),("fictional","fictional"))
                check.assertLessEqual(len(batch),12)
                check.assertLessEqual(sum(m.pilot.units(j["text"]) for j in batch),20000)
                ids=[j["id"] for j in batch]
                check.assertTrue(acknowledged.isdisjoint(ids) and saved.isdisjoint(ids))
                requested.extend(ids)
                if failure=="network" and calls==2:
                    raise OSError("fictional transport interruption")
                is_partial=(failure=="partial" and calls==2) or (failure=="segment" and calls==1)
                retained=batch[:1] if is_partial else batch
                saved.update(j["id"] for j in retained)
                return {"ok":True,"interrupted":is_partial,"results":[{"id":j["id"],"text":fake_text(j)}
                        for j in retained]}
            with patch.object(m.pilot,"call_google",side_effect=fake_transport),patch.object(m.pilot.time,"sleep"):
                if failure:
                    with check.assertRaisesRegex(RuntimeError,"translation_interrupted_checkpoint_retained"):
                        daily.refresh(root,credentials,now=at)
                else:
                    report=daily.refresh(root,credentials,now=at)
                    check.assertEqual((report["approved_pairs"],report["pending_pairs"]),(1200-expected_pending,expected_pending))
            check.assertEqual(len(saved),expected_saved)
            check.assertEqual(requested,raw_prefix[:len(requested)])
            check.assertLessEqual(len(requested),120)
            if expected_batch_calls is not None:check.assertEqual(calls,expected_batch_calls)
            acknowledged.update(saved)
            checkpoint=m.read(cache_path)
            check.assertIs(checkpoint["production_authorized"],False)
            _,remaining,_=m.pilot.make_plan(current,checkpoint)
            check.assertEqual({j["id"] for j in remaining},job_ids-acknowledged)
            check.assertEqual(source.read_bytes(),same_catalog)
            check.assertEqual(review.read_bytes(),immutable_review)
            overlay=m.read(out);q=m.read(queue)
            check.assertEqual(len(overlay["entries"]),300)
            check.assertEqual({tuple(row) for row in overlay["reviewRequired"]},affected)
            check.assertIs(q["production_authorized"],False)
            check.assertEqual({(row["id"],row["language"]) for row in q["records"]},affected)
            check.assertEqual(sum(row["approved"] for row in q["counts"].values()),1200-expected_pending)
            # Even a successfully generated candidate stays absent from the
            # approved language map until a human/authorized decision exists.
            for pid,entry in overlay["entries"].items():
                for lang in m.pilot.LANGS:
                    if (pid,lang) in affected:check.assertNotIn(lang,entry["translations"])
                    else:check.assertEqual(entry["translations"][lang],initial_overlay["entries"][pid]["translations"][lang])
            return q,remaining

        if scenario=="budget":
            q,remaining=attempt(successor,now,expected_saved=120,expected_batch_calls=10)
            check.assertEqual(len(remaining),8)
            check.assertEqual(sum(v["missing"] for v in q["counts"].values()),4)
            q,remaining=attempt(successor,now+timedelta(hours=1),expected_saved=8,expected_batch_calls=1)
        elif scenario=="network":
            # 12 complete, then transport fails. Only those 12 are proven
            # saved. The second attempted batch has unknown remote outcome.
            q,remaining=attempt(successor,now,"network",expected_saved=12,expected_batch_calls=2)
            check.assertEqual(len(remaining),116)
            # A change in the price/time of the same article is not a request
            # to translate its existing name/description again.
            successor=copy.deepcopy(successor)
            successor["products"][0]["price"]+=1
            q,remaining=attempt(successor,now+timedelta(hours=1),expected_saved=116,expected_batch_calls=10)
        elif scenario=="partial":
            # Second response confirms only its first item; save that item
            # and resume precisely the unfinished 115 jobs.
            q,remaining=attempt(successor,now,"partial",expected_saved=13,expected_batch_calls=2)
            check.assertEqual(len(remaining),115)
            q,remaining=attempt(successor,now+timedelta(hours=1),expected_saved=115,expected_batch_calls=10)
        elif scenario=="segment":
            q,remaining=attempt(successor,now,"segment",expected_saved=1)
            check.assertTrue(any("segment" in j for j in jobs))
            check.assertEqual(len(remaining),expected_jobs-1)
            # The first confirmed segment survives the interruption even
            # though no full description exists for that language yet.
            j=jobs[0]
            check.assertIn("segment",j)
            stored=m.read(cache_path)["entries"][j["pid"]]["translations"][j["lang"]][j["field"]]
            check.assertEqual(stored["segments"][j["segment"]]["hash"],j["segmentHash"])
            q,remaining=attempt(successor,now+timedelta(hours=1),expected_saved=expected_jobs-1)
        else:raise AssertionError("unknown fixture")
        check.assertFalse(remaining)
        check.assertEqual(acknowledged,job_ids)
        check.assertEqual(sum(v["missing"] for v in q["counts"].values()),0)
        q,remaining=attempt(successor,now+timedelta(hours=2),expected_saved=0,expected_batch_calls=0)
        check.assertFalse(remaining)
        check.assertEqual(len(q["records"]),expected_pending)
        print(f"SYNTHETIC_TRANSLATION_RETRY_{scenario.upper()}=PASS jobs={expected_jobs} unapproved_pairs={expected_pending}")


def rehearse_budgets(fixtures):
    for scenario in ("budget","network","partial"):
        rehearsal_budget(fixtures["original"],fixtures["bulk"],scenario,128,64)
    segmented=copy.deepcopy(fixtures["original"])
    segmented["updatedAt"]=fixtures["bulk"]["updatedAt"]
    # Longer than 5k but below the field max, with real sentence boundaries.
    # This proves the budget/acknowledgement unit can be a segment rather
    # than a whole text field; the test does not claim semantic approval.
    p=segmented["products"][0]
    p["description"]="Marca: medida 40 cm. " * 260
    rehearsal_budget(fixtures["original"],segmented,"segment",8,4)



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
    rehearse_budgets(fixtures)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--selector",type=Path,required=True)
    run(p.parse_args().selector)
