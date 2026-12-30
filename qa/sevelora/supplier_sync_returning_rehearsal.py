"""Rehearse stockout and re-entry with the real selector and worker.

Everything is fictitious; archive is staged only in a disposable directory.
Run the installed algorithm first, then isolate the old proposal as a regression fixture.
"""
import argparse
import copy
import hashlib
import json
from datetime import datetime
from pathlib import Path
import stat
import subprocess
import tempfile
from unittest.mock import patch

from supplier_sync_midnight_rehearsal import daily,m,complete,decisions,check
import supplier_sync_returning_archive as a

NODE = """
import assert from 'node:assert/strict';
import {fixtureRows} from './scripts/vivelavita-fixture.mjs';
import {normalizeVivelavita as select} from './scripts/sync-vivelavita.mjs';
import {slots} from './scripts/vivelavita-selection-policy.mjs';
import {catalogHealth} from './scripts/check-vivelavita-health.mjs';
const rows=fixtureRows().map(r=>({...r,brand:'Marca',title:'Marca artigo',description:'Marca: medida 20 cm.'}));
const victim=rows.find(r=>slots.has(r.id));
const day=i=>new Date(Date.UTC(2026,0,i));
const initial=select(rows,day(1));
const extra={...victim,id:'99912399',product_type:'Unmapped supplier category'};
const absent=select([...rows.filter(r=>r.id!==victim.id),extra],day(2),initial);
const held=select(rows.map(r=>r.id===victim.id?{...r,description:'A venda deste produto é proibida em qualquer canal de comércio eletrônico.'}:r),day(3),absent);
const returned=select(rows.map(r=>({...r,sale_price:'19.00'})),day(3),absent);
const changed=select(rows.map(r=>r.id===victim.id?{...r,description:'Marca: medida 40 cm.'}:r),day(3),absent);
for(const c of [initial,absent,held,returned,changed])catalogHealth(c,new Date(c.updatedAt).valueOf());
assert.deepEqual([initial,absent,held,returned,changed].map(c=>c.products.length),[300,299,299,300,300]);
assert.ok(!absent.products.some(p=>p.id===victim.id)&&!held.products.some(p=>p.id===victim.id));
assert.ok(returned.products.some(p=>p.id===victim.id));
process.stdout.write(JSON.stringify({initial,absent,held,returned,changed,victim:victim.id}));
"""


def integrated(selector):
    import os
    fx=json.loads(subprocess.run(["node","--input-type=module","-e",NODE],cwd=selector,
                                 check=True,capture_output=True,text=True).stdout)
    pid=fx["victim"]
    with tempfile.TemporaryDirectory() as name:
        root=Path(name);priv=root/".private/google-localization";priv.mkdir(parents=True)
        data=root/"data";(data/"localization").mkdir(parents=True)
        creds=root/"fake";creds.mkdir()
        (creds/"google-url").write_text("fictional");(creds/"google-secret").write_text("fictional")
        src=data/"vivelavita-catalog.json";out=data/"localization/vivelavita-catalog.json.translations.json"
        cache=priv/"candidates.json";review=priv/"review.json";queue=priv/"review-queue.json"
        archive=priv/m.returns.NAME
        m.pilot.save(priv/"activation.json",{"schema":1,"engine":m.ENGINE,"enabled":True})
        prior,jobs,_=m.pilot.make_plan(fx["initial"],{})
        complete(prior,jobs);m.pilot.save(cache,prior)
        approved=decisions(fx["initial"],prior)
        # The approved English text differs from the original machine output.
        en=next(x for x in approved["approvals"] if x["id"]==pid and x["language"]=="en")
        target={"name":"Marca reviewed item","description":"Marca: dimension 20 cm."}
        en.update(text=target,targetHash=m.pair_hash(target))
        m.pilot.save(review,approved)
        published=m.build(fx["initial"],prior,approved,require_complete=True)[0]
        m.pilot.save(out,published)
        def run_day(day,total,pending,expected_jobs=0):
            c=fx[day]
            m.pilot.save(src,c);before=src.read_bytes(),review.read_bytes()
            called=[]
            def fake(args):
                cat,_=m.pilot.load_catalog(src)
                planned,todo,_=m.pilot.make_plan(cat,m.read(cache))
                called.append(len(todo));complete(planned,todo)
                # A changed translation response cannot satisfy an old review.
                for j in todo:
                    if j["field"]=="name":
                        planned["entries"][j["pid"]]["translations"][j["lang"]]["name"]["text"]="Marca alternate item"
                m.pilot.save(cache,planned)
            stats=daily.refresh(root,creds,invoke=fake,now=datetime.fromisoformat(c["updatedAt"].replace("Z","+00:00")))
            check.assertEqual(called,[expected_jobs] if expected_jobs else [])
            check.assertEqual((stats["approved_pairs"],stats["pending_pairs"]),(total,pending))
            check.assertEqual((src.read_bytes(),review.read_bytes()),before)
            check.assertEqual(len(m.read(queue)["records"]),pending)
            return m.read(out)
        run_day("initial",1200,0)
        check.assertFalse(archive.exists())
        frozen={p:p.read_bytes() for p in (out,cache,review,queue)}
        replace=os.replace
        def fail_archive(a,b):
            if Path(b)==archive:raise OSError("fixture disk")
            replace(a,b)
        with patch.object(os,"replace",side_effect=fail_archive):
            with check.assertRaises(OSError):run_day("absent",1196,0)
        check.assertEqual(frozen,{p:p.read_bytes() for p in frozen})
        def fail_cache(a,b):
            if Path(b)==cache:raise OSError("fixture disk")
            replace(a,b)
        with patch.object(os,"replace",side_effect=fail_cache):
            with check.assertRaises(OSError):run_day("absent",1196,0)
        check.assertEqual(frozen,{p:p.read_bytes() for p in frozen})
        saved=archive.read_bytes()
        first=run_day("absent",1196,0)
        check.assertNotIn(pid,first["entries"]);check.assertNotIn(pid,m.read(cache)["entries"])
        check.assertEqual(saved,archive.read_bytes())
        check.assertEqual(stat.S_IMODE(archive.stat().st_mode),0o600)
        records=m.read(archive)
        check.assertEqual(len(records["entries"]),4)
        for row in records["entries"]:
            check.assertEqual(set(row),{"id","language","text","approval","source","raw","candidate","savedAt"})
            check.assertEqual(row["text"],published["entries"][pid]["translations"][row["language"]])
        check.assertFalse(records["production_authorized"])
        absent={p:p.read_bytes() for p in (out,cache,review,queue,archive)}
        def reset():
            for path,data in absent.items():path.write_bytes(data)
        run_day("held",1196,0)
        check.assertEqual(run_day("returned",1200,0),published)
        check.assertEqual(run_day("returned",1200,0),published)
        check.assertEqual(m.read(archive)["entries"],[])
        withdrawn=copy.deepcopy(approved)
        withdrawn["approvals"]=[d for d in withdrawn["approvals"] if d["id"]!=pid]
        m.pilot.save(review,withdrawn)
        check.assertFalse(run_day("returned",1196,4)["entries"][pid]["translations"])
        reset();m.pilot.save(review,withdrawn)
        run_day("returned",1196,4,8)
        check.assertFalse(m.read(archive)["entries"])
        reset();run_day("changed",1196,4,8)
        reset();bad=copy.deepcopy(records);bad["entries"][0]["text"]["description"]="Fictional 90 cm."
        m.pilot.save(archive,bad)
        # All other languages still recover. Only one goes to the translator.
        recovered=run_day("returned",1199,1,2)
        check.assertNotIn(bad["entries"][0]["language"],recovered["entries"][pid]["translations"])
        reset();archive.write_bytes(b"corrupt")
        run_day("returned",1196,4,8)
        check.assertEqual(archive.read_bytes(),b"corrupt")
        reset();archive.chmod(0o644)
        with check.assertRaises(ValueError):m.returns.read_private(m,archive)
        archive.chmod(0o600)
        today=records["entries"][0]["savedAt"]
        check.assertFalse(m.returns.valid_rows(m,records,m.decisions(approved),today+m.returns.TTL))
        check.assertEqual(len(m.returns.valid_rows(m,records,m.decisions(approved),today+m.returns.TTL-1)),4)
        m.returns.expire(m,priv,approved,today+m.returns.TTL-3600)
        check.assertFalse(m.read(archive)["entries"])
        with patch.object(m.returns,"MAX_PAIRS",2):
            check.assertEqual(len(m.returns.bound(m,dict(enumerate(records["entries"])))["entries"]),2)
        with patch.object(m.returns,"MAX_BYTES",512):
            check.assertLessEqual(len(m.pilot.encode(m.returns.bound(m,dict(enumerate(records["entries"]))))),512)
        with patch.object(m.returns,"checkpoint",wraps=m.returns.checkpoint):
            reset()
            with check.assertRaisesRegex(ValueError,"generation_changed_restart"):
                def changed():
                    raise ValueError("generation_changed_restart")
                m.returns.checkpoint(m,priv,fx["returned"],m.read(cache),first,approved,today,changed)
            check.assertEqual(archive.read_bytes(),saved)
        print("INTEGRATED_RETURN=PASS approved targets only, 300->299->300, no provider, withdrawal, change, hold, expiry and failed writes")


def run(selector):
    fx=json.loads(subprocess.run(["node","--input-type=module","-e",NODE],cwd=selector,
                                 check=True,capture_output=True,text=True).stdout)
    initial,absent,held,returned,changed=(fx[k] for k in ("initial","absent","held","returned","changed"))
    pid=fx["victim"];old_product=next(p for p in initial["products"] if p["id"]==pid)
    current_product=next(p for p in returned["products"] if p["id"]==pid)
    check.assertEqual(m.guard.source_hash(old_product),m.guard.source_hash(current_product))
    with tempfile.TemporaryDirectory() as name:
        root=Path(name);private=root/".private/google-localization";private.mkdir(parents=True)
        data=root/"data";(data/"localization").mkdir(parents=True)
        creds=root/"fake-credentials";creds.mkdir()
        (creds/"google-url").write_text("fictional");(creds/"google-secret").write_text("fictional")
        source=data/"vivelavita-catalog.json";out=data/"localization/vivelavita-catalog.json.translations.json"
        cache_path=private/"candidates.json";review=private/"review.json";queue=private/"review-queue.json"
        archive_path=private/"offline-fixture-returning.json"
        m.pilot.save(private/"activation.json",{"schema":1,"engine":m.ENGINE,"enabled":True})
        cache,jobs,_=m.pilot.make_plan(initial,{})
        complete(cache,jobs);m.pilot.save(cache_path,cache)
        approved=decisions(initial,cache)
        # One approved target was editorially changed. Returning it must
        # recover that exact approved wording, not the original candidate.
        d=next(x for x in approved["approvals"] if x["id"]==pid and x["language"]=="en")
        special={"name":"Marca reviewed item","description":"Marca: dimension 20 cm."}
        check.assertTrue(m.accepted(old_product,special,"en"))
        d["text"]=special;d["targetHash"]=m.pair_hash(special)
        check.assertNotEqual(d["candidateHash"],d["targetHash"])
        m.pilot.save(review,approved)
        initial_overlay=m.build(initial,cache,approved,require_complete=True)[0];m.pilot.save(out,initial_overlay)
        date=lambda c:datetime.fromisoformat(c["updatedAt"].replace("Z","+00:00"))
        departed_at=int(date(absent).timestamp())
        returned_at=int(date(returned).timestamp())
        no_calls=[]
        def unavailable(args):
            no_calls.append(1)
            raise OSError("fictional provider unavailable")
        def different(args):
            c,_=m.pilot.load_catalog(args.catalogue)
            planned,jobs,_=m.pilot.make_plan(c,m.read(args.cache))
            for batch in m.pilot.batches(jobs):
                m.pilot.apply_result(planned,batch,{"results":[{"id":j["id"],"text":
                    "Marca alternate item" if j["field"]=="name" else "Marca: length 20 cm."} for j in batch]})
            m.pilot.save(args.cache,planned)
        def forbidden(args):raise AssertionError("unexpected provider invocation")
        def refresh(c,invoke=forbidden,approved_count=None,pending_count=None,fail=False):
            m.pilot.save(source,c);before=source.read_bytes()
            if fail:
                with check.assertRaisesRegex(RuntimeError,"translation_interrupted_checkpoint_retained"):
                    daily.refresh(root,creds,invoke=invoke,now=date(c))
            else:
                rep=daily.refresh(root,creds,invoke=invoke,now=date(c))
                check.assertEqual((rep["approved_pairs"],rep["pending_pairs"]),(approved_count,pending_count))
            check.assertEqual(source.read_bytes(),before)
            return m.read(out)
        archive,seeded,restored=a.reconcile(m,absent,cache,initial_overlay,approved,a.empty(m),departed_at)
        check.assertEqual((len(archive["entries"]),restored),(4,0));check.assertIs(archive["production_authorized"],False)
        check.assertTrue(all(r["id"]==pid for r in archive["entries"]))
        # Capture is idempotent on a crash before pruning; same evidence
        # cannot renew its expiration merely by re-running.
        replay,_,_=a.reconcile(m,absent,cache,initial_overlay,approved,archive,departed_at+60)
        check.assertEqual(replay,archive)
        bounded,_,_=a.reconcile(m,absent,cache,initial_overlay,approved,a.empty(m),departed_at,max_pairs=2)
        check.assertEqual(len(bounded["entries"]),2)
        budget=max(512,len(m.pilot.encode(a.empty(m)))+max(len(m.pilot.encode(r)) for r in archive["entries"])+1)
        bounded,_,_=a.reconcile(m,absent,cache,initial_overlay,approved,a.empty(m),departed_at,max_bytes=budget)
        check.assertLess(len(bounded["entries"]),4);check.assertLessEqual(len(m.pilot.encode(bounded)),budget)
        # Use the established private atomic writer. A failed rename leaves
        # the previous evidence untouched and no partial file.
        m.pilot.save(archive_path,a.empty(m));oldbytes=archive_path.read_bytes()
        with patch.object(m.pilot.os,"replace",side_effect=OSError("fictional disk/rename failure")):
            with check.assertRaises(OSError):m.pilot.save(archive_path,archive)
        check.assertEqual(archive_path.read_bytes(),oldbytes)
        check.assertFalse(list(private.glob(".google-candidates-*")))
        m.pilot.save(archive_path,archive)
        check.assertEqual(stat.S_IMODE(archive_path.stat().st_mode),0o600)
        # Existing worker prunes both current cache and public translations.
        first=refresh(absent,approved_count=1196,pending_count=0)
        check.assertNotIn(pid,first["entries"]);check.assertNotIn(pid,m.read(cache_path)["entries"])
        check.assertNotIn("archive",m.read(queue));check.assertNotIn("archive",first)
        checkpoint={p:p.read_bytes() for p in (out,cache_path,review,queue)}
        def reset():
            for p,b in checkpoint.items():p.write_bytes(b)  # disposable fixture only
        def pending_for(overlay):
            check.assertEqual(overlay["entries"][pid]["translations"],{})
            check.assertEqual({tuple(row) for row in overlay["reviewRequired"]},{(pid,l) for l in m.pilot.LANGS})
        # Baseline bug: current decision still present, but no original candidate.
        pending_for(refresh(returned,invoke=unavailable,fail=True));check.assertEqual(len(no_calls),1)
        reset()
        different_overlay=refresh(returned,invoke=different,approved_count=1196,pending_count=4)
        pending_for(different_overlay)
        raw=m.candidate(current_product,m.read(cache_path),"en")
        check.assertTrue(m.accepted(current_product,raw,"en"));check.assertNotEqual(m.pair_hash(raw),d["candidateHash"])
        print("SYNTHETIC_RETURN_BASELINE=CONFIRMED same-source approval stranded after stockout and changed/provider-down response")

        def staged(c,expected,now=returned_at,manifest=None):
            # This rehearses the minimal proposed pre-plan step only. A
            # production adapter would hold existing refresh/cache locks and
            # re-bind source and review fingerprints before any write.
            manifest=manifest if manifest is not None else m.read(review)
            next_archive,inputs,n=a.reconcile(m,c,m.read(cache_path),m.read(out),manifest,m.read(archive_path),now)
            check.assertEqual(n,expected)
            m.pilot.save(archive_path,next_archive)
            m.pilot.save(cache_path,inputs)
            return next_archive
        # A crash after the archive checkpoint but before saving seeded
        # input must leave cache, active review and public overlay untouched.
        reset()
        next_archive,inputs,n=a.reconcile(m,returned,m.read(cache_path),m.read(out),m.read(review),archive,returned_at)
        check.assertEqual(n,4)
        m.pilot.save(archive_path,next_archive)
        before={p:p.read_bytes() for p in (out,cache_path,review,queue)}
        with patch.object(m.pilot.os,"replace",side_effect=OSError("fictional second checkpoint failure")):
            with check.assertRaises(OSError):m.pilot.save(cache_path,inputs)
        check.assertEqual({p:p.read_bytes() for p in before},before)
        check.assertEqual(m.read(archive_path),next_archive)
        staged(returned,4)
        check.assertEqual(refresh(returned,approved_count=1200,pending_count=0)["entries"][pid],initial_overlay["entries"][pid])
        reset()
        # Reproduce the different candidate result again only in this fixture.
        pending_for(refresh(returned,invoke=different,approved_count=1196,pending_count=4))
        # Even if the provider had already emitted different wording, the
        # exact historical candidate can be reused with the CURRENT approval.
        staged(returned,4)
        recovered=refresh(returned,approved_count=1200,pending_count=0)
        check.assertEqual(recovered["entries"][pid],initial_overlay["entries"][pid])
        check.assertEqual(recovered["entries"][pid]["translations"]["en"],special)
        for key,row in recovered["entries"].items():
            if key!=pid:check.assertEqual(row,initial_overlay["entries"][key])
        reset();staged(returned,4)
        check.assertEqual(refresh(returned,approved_count=1200,pending_count=0),recovered)
        # Historical root-owned baseline can supply exact candidate bytes
        # ONLY if the current decision and source still match.
        reset();raw_initial=m.pilot.encode(cache);digest=hashlib.sha256(raw_initial).hexdigest()
        inputs,n=a.seed_from_verified_initial(m,returned,m.read(cache_path),approved,raw_initial,digest,returned_at)
        check.assertEqual(n,4);m.pilot.save(cache_path,inputs)
        check.assertEqual(refresh(returned,approved_count=1200,pending_count=0),recovered)
        with check.assertRaises(ValueError):
            a.seed_from_verified_initial(m,returned,m.read(cache_path),approved,raw_initial+b" ",digest,returned_at)
        # Changed raw PT, hold (real selector rejects it), and absent
        # review decision are never restored from old evidence.
        reset();staged(changed,0);pending_for(refresh(changed,invoke=unavailable,fail=True))
        reset();staged(held,0);h=refresh(held,approved_count=1196,pending_count=0)
        check.assertNotIn(pid,h["entries"]);check.assertNotIn(pid,m.read(cache_path)["entries"])
        reset();revoked=copy.deepcopy(approved);revoked["approvals"]=[r for r in revoked["approvals"] if r["id"]!=pid]
        m.pilot.save(review,revoked)
        # A proposed rollback/revocation must not be reversed by a private
        # archive even if the historical candidate file still exists.
        check.assertFalse(staged(returned,0,manifest=revoked)["entries"])
        _,n=a.seed_from_verified_initial(m,returned,m.read(cache_path),revoked,raw_initial,digest,returned_at)
        check.assertEqual(n,0);pending_for(refresh(returned,invoke=unavailable,fail=True))
        # Current editorial corrections are a second source fingerprint;
        # unchanged supplier text alone cannot revive an obsolete decision.
        reset();m.pilot.save(archive_path,archive)
        changed_review=copy.deepcopy(approved)
        corrected={k:current_product[k] for k in ("id","brand","name","description")}
        corrected["description"]="Marca: medida 21 cm."
        changed_review["sourceCorrections"]={pid:{"rawSourceHash":m.guard.source_hash(current_product),
            "proposedSourceHash":m.guard.source_hash(corrected),"source":corrected}}
        m.pilot.save(review,changed_review)
        staged(returned,0,manifest=changed_review)
        # Exact initial bytes without a valid current authorization are useless.
        unapproved=copy.deepcopy(approved);unapproved["production_authorized"]=False
        with check.assertRaises(ValueError):
            a.seed_from_verified_initial(m,returned,m.read(cache_path),unapproved,raw_initial,digest,returned_at)
        # A previously blocked pair is not captured merely because an overlay
        # still contains its text.
        blocked=copy.deepcopy(initial_overlay);blocked["reviewRequired"]=[[pid,"en"]]
        kept,_,_=a.reconcile(m,absent,cache,blocked,approved,a.empty(m),departed_at)
        check.assertEqual(len(kept["entries"]),3)
        # Expired snapshots do not revive; previous overlay is the absent one.
        reset();m.pilot.save(archive_path,archive)
        check.assertFalse(staged(returned,0,now=departed_at+a.TTL_SECONDS)["entries"])
        pending_for(refresh(returned,invoke=unavailable,fail=True))
        # Changed decision fingerprints, missing source hash, corrupt header
        # or cache cannot act as authority. Restore only proven input pairs.
        reset();m.pilot.save(archive_path,archive)
        tampered=copy.deepcopy(archive);tampered["entries"][0]["candidate"]["name"]["text"]+=" mismatch"
        _,_,n=a.reconcile(m,returned,m.read(cache_path),m.read(out),approved,tampered,returned_at)
        check.assertEqual(n,3)
        bad=copy.deepcopy(archive);bad["production_authorized"]=True
        with check.assertRaises(ValueError):
            a.reconcile(m,returned,m.read(cache_path),m.read(out),approved,bad,returned_at)
        print("SYNTHETIC_RETURN_ARCHIVE=PASS no provider for identical active approval; hold/changed/revoked/expired refuse; bounded private checkpoint; failed replace retained prior bytes")


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--selector",type=Path,required=True)
    selector=p.parse_args().selector
    integrated(selector)
    # Isolate the pre-upgrade failure and the original candidate-based proposal.
    # No production switch or activation parameter disables the real checkpoint.
    with patch.object(m.returns,"checkpoint",side_effect=lambda mod,private,catalog,cache,*rest:cache):
        run(selector)
