#!/usr/bin/env python3
import copy
import importlib.util
import json
import os
import tempfile
from datetime import datetime, timezone, timedelta
from pathlib import Path
from types import SimpleNamespace
s=importlib.util.spec_from_file_location("daily",Path(__file__).with_name("sevelora-google-daily.py"))
d=importlib.util.module_from_spec(s);s.loader.exec_module(d)
m=d.m
now=datetime.now(timezone.utc)
with tempfile.TemporaryDirectory() as name:
    root=Path(name);private=root/".private/google-localization";private.mkdir(parents=True)
    data=root/"data";(data/"localization").mkdir(parents=True);creds=root/"credentials";creds.mkdir()
    (creds/"google-url").write_text("test-only-url");(creds/"google-secret").write_text("test-only-secret")
    products=[{"id":str(10000+i),"name":"Marca artigo","description":"Marca: medida 20 cm.","brand":"Marca","price":20} for i in range(300)]
    catalog={"version":1,"merchantId":"vivelavita","feedId":"pt-top2000","updatedAt":now.isoformat(),"products":products}
    source=data/"vivelavita-catalog.json"
    m.pilot.save(source,catalog)
    cache,jobs,_=m.pilot.make_plan(catalog,{})
    for batch in m.pilot.batches(jobs):
        m.pilot.apply_result(cache,batch,{"results":[{"id":j["id"],"text":"Marca item" if j["field"]=="name" else "Marca: length 20 cm."} for j in batch]})
    m.pilot.save(private/"candidates.json",cache)
    m.pilot.save(private/"activation.json",{"schema":1,"engine":m.ENGINE,"enabled":True})
    approvals=[]
    for p in products:
        for l in m.pilot.LANGS:
            raw=m.candidate(p,cache,l)
            approvals.append({"id":p["id"],"language":l,"sourceHash":m.guard.source_hash(p),
                "candidateHash":m.pair_hash(raw),"targetHash":m.pair_hash(raw),"decision":"approved","reviewedFields":["name","description"]})
    review={"schema":1,"engine":m.ENGINE,"production_authorized":True,"reviewedBy":"synthetic fixture only","approvals":approvals}
    m.pilot.save(private/"review.json",review)
    overlay,_=m.build(catalog,cache,review,require_complete=True)
    output=data/"localization/vivelavita-catalog.json.translations.json"
    m.pilot.save(output,overlay)
    calls=[]
    def forbidden(args):raise AssertionError("no translation permitted on no-change or price-only run")
    report=d.refresh(root,creds,invoke=forbidden,now=now)
    assert report["approved_pairs"]==1200 and report["pending_pairs"]==0
    assert not m.read(private/"review-queue.json")["records"]
    catalog["products"][0]["price"]=30
    m.pilot.save(source,catalog)
    report=d.refresh(root,creds,invoke=forbidden,now=now)
    assert report["approved_pairs"]==1200
    assert not m.read(private/"review-queue.json")["records"]
    catalog["products"].pop()
    m.pilot.save(source,catalog)
    before=source.read_bytes()
    report=d.refresh(root,creds,invoke=forbidden,now=now)
    assert report["approved_pairs"]==1196 and report["pending_pairs"]==0
    assert source.read_bytes()==before
    assert "10299" not in m.read(private/"candidates.json")["entries"]
    assert "10299" not in m.read(output)["entries"]
    assert not m.read(private/"review-queue.json")["records"]
    catalog["products"][0]["description"]="Marca: medida 40 cm."
    m.pilot.save(source,catalog)
    before=source.read_bytes()
    def partial(args):
        calls.append(1)
        c,_=m.pilot.load_catalog(args.catalogue)
        old=m.read(args.cache)
        planned,jobs,_=m.pilot.make_plan(c,old)
        assert len(jobs)==4
        m.pilot.apply_result(planned,[jobs[0]],{"results":[{"id":jobs[0]["id"],"text":"Marca: length 40 cm."}]})
        m.pilot.save(args.cache,planned)
        raise RuntimeError("simulated provider unavailable")
    try:d.refresh(root,creds,invoke=partial,now=now);raise AssertionError("failure hidden")
    except RuntimeError as e:assert str(e)=="translation_interrupted_checkpoint_retained"
    assert source.read_bytes()==before and calls==[1]
    result=m.read(output)
    assert len(result["entries"])==299 and len(result["reviewRequired"])==4
    assert products[-1]["id"] in result["entries"]
    assert str(10299) not in result["entries"]
    assert not result["entries"][products[0]["id"]]["translations"]
    queue=m.read(private/"review-queue.json")
    assert queue["production_authorized"] is False
    assert len(queue["records"])==4
    assert {row["id"] for row in queue["records"]}=={products[0]["id"]}
    assert sum(x["approved"] for x in queue["counts"].values())==1192
    assert "SEVELORA_SECRET" not in os.environ
    # Stale and undersized authoritative sources cannot trigger Google.
    catalog["updatedAt"]=(now-timedelta(hours=37)).isoformat()
    m.pilot.save(source,catalog)
    try:d.refresh(root,creds,invoke=forbidden,now=now);raise AssertionError("stale source accepted")
    except ValueError as e:assert str(e)=="source_not_authoritative"
print("PASS initial cache bootstrap, no-change and price-only, interruption checkpoint, removal, stale fallback, separate output, fresh source gate")

# Private candidate refresh must work without an approval manifest, an approved
# overlay, or a writable production localization directory.
with tempfile.TemporaryDirectory() as name:
    root=Path(name);private=root/".private/google-localization";private.mkdir(parents=True)
    data=root/"data";data.mkdir();creds=root/"credentials";creds.mkdir()
    source=data/"vivelavita-catalog.json"
    products=[{"id":str(10000+i),"name":"Marca artigo","description":"Marca: medida 20 cm.","brand":"Marca","price":20} for i in range(300)]
    catalog={"version":1,"merchantId":"vivelavita","feedId":"pt-top2000","updatedAt":now.isoformat(),"products":products}
    m.pilot.save(source,catalog)
    cache,jobs,_=m.pilot.make_plan(catalog,{})
    for batch in m.pilot.batches(jobs):
        m.pilot.apply_result(cache,batch,{"results":[{"id":j["id"],"text":"Marca item" if j["field"]=="name" else "Marca: length 20 cm."} for j in batch]})
    m.pilot.save(private/"candidates.json",cache)
    m.pilot.save(private/"activation.json",{"schema":1,"engine":m.ENGINE,"enabled":True,"mode":"candidate_only"})
    before=source.read_bytes()
    # No credential files: a cache hit must not read them or call Google.
    report=d.refresh(root,creds,invoke=forbidden,now=now)
    assert report["mode"]=="candidate_only" and report["approved_pairs"]==0 and report["pending_pairs"]==1200
    assert report["missing_pairs"]==0 and report["production_authorized"] is False
    assert source.read_bytes()==before and not (data/"localization").exists()
    assert not (private/"review.json").exists()
    assert len(m.read(private/"review-queue.json")["records"])==1200
    catalog["products"][0]["price"]=30
    m.pilot.save(source,catalog)
    report=d.refresh(root,creds,invoke=forbidden,now=now)
    assert report["missing_pairs"]==0 and not (data/"localization").exists()
    # A missing approved overlay still blocks the original production mode.
    m.pilot.save(private/"activation.json",{"schema":1,"engine":m.ENGINE,"enabled":True})
    try:d.refresh(root,creds,invoke=forbidden,now=now);raise AssertionError("initial gate bypass")
    except (ValueError,FileNotFoundError):pass
    assert not (data/"localization").exists()
    m.pilot.save(private/"activation.json",{"schema":1,"engine":m.ENGINE,"enabled":True,"mode":"candidate_only"})
    (creds/"google-url").write_text("test-only-url");(creds/"google-secret").write_text("test-only-secret")
    catalog["products"][0]["description"]="Marca: medida 40 cm."
    m.pilot.save(source,catalog);before=source.read_bytes()
    calls=[]
    try:d.refresh(root,creds,invoke=partial,now=now);raise AssertionError("failure hidden")
    except RuntimeError as e:assert str(e)=="translation_interrupted_checkpoint_retained"
    assert calls==[1] and source.read_bytes()==before and not (data/"localization").exists()
    q=m.read(private/"review-queue.json")
    assert q["production_authorized"] is False and len(q["records"])==1200
    assert sum(x["approved"] for x in q["counts"].values())==0
    assert sum(x["missing"] for x in q["counts"].values())==3
print("PASS private candidate-only daily mode, no production overlay access, no-change and price-only reuse, partial checkpoint, original activation gate preserved")


# Aggregate review inspection: a stocked product can have four different
# localization outcomes without the audit approving anything or calling Google.
with tempfile.TemporaryDirectory() as name:
    import contextlib
    import io
    import sys
    from unittest.mock import patch

    root=Path(name)
    private=root/".private/google-localization"
    data=root/"data"
    (data/"localization").mkdir(parents=True)
    private.mkdir(parents=True)
    products=[{"id":str(10000+i),"name":"Marca artigo","description":"Marca: medida 20 cm.",
               "brand":"Marca","price":20} for i in range(300)]
    catalog={"version":1,"merchantId":"vivelavita","feedId":"pt-top2000",
             "updatedAt":now.isoformat(),"products":products}
    source=data/"vivelavita-catalog.json"
    m.pilot.save(source,catalog)
    catalog,sha=m.pilot.load_catalog(source)
    cache,jobs,_=m.pilot.make_plan(catalog,{})
    cache["sourceCatalogSha256"]=sha
    for batch in m.pilot.batches(jobs):
        m.pilot.apply_result(cache,batch,{"results":[
            {"id":j["id"],"text":"Marca item" if j["field"]=="name" else "Marca: length 20 cm."}
            for j in batch]})
    approvals=[]
    for p in catalog["products"]:
        for lang in m.pilot.LANGS:
            raw=m.candidate(p,cache,lang)
            approvals.append({"id":p["id"],"language":lang,"sourceHash":m.guard.source_hash(p),
                "candidateHash":m.pair_hash(raw),"targetHash":m.pair_hash(raw),
                "decision":"approved","reviewedFields":["name","description"]})
    review={"schema":1,"engine":m.ENGINE,"production_authorized":True,
            "reviewedBy":"synthetic fixture only","approvals":approvals}
    overlay,_=m.build(catalog,cache,review,require_complete=True)
    output=data/"localization/vivelavita-catalog.json.translations.json"
    helper=d.load("translation_status","sevelora-google-translation-status.py")
    p=catalog["products"][0]
    for lang in ("en","fr","de"):
        overlay["entries"][p["id"]]["translations"].pop(lang)
        overlay["reviewRequired"].append([p["id"],lang])
    cache["entries"][p["id"]]["translations"]["fr"]["description"]["text"]="Marca : mesure 40 cm."
    cache["entries"][p["id"]]["translations"]["de"].pop("description")
    paths=(source,private/"candidates.json",private/"review.json",output)
    for path,document in zip(paths[1:],(cache,review,overlay)):
        m.pilot.save(path,document)
    before=tuple(path.read_bytes() for path in paths)
    report=helper.inspect(root,now=now)
    assert report["pending_pairs"]==3 and report["status"]=="pending"
    assert report["totals"]=={
        "approved":1197,"missing_candidate":1,"needs_structural_review":1,
        "awaiting_semantic_review":1}
    assert report["by_language"]["en"]["awaiting_semantic_review"]==1
    assert report["by_language"]["fr"]["needs_structural_review"]==1
    assert report["by_language"]["de"]["missing_candidate"]==1
    assert tuple(path.read_bytes() for path in paths)==before
    stdout=io.StringIO()
    with contextlib.redirect_stdout(stdout),patch.object(sys,"argv",["translation-status",str(root)]):
        assert helper.main()==0
    assert "Marca" not in stdout.getvalue() and p["id"] not in stdout.getvalue()
    catalog["products"][0]["price"]+=1
    m.pilot.save(source,catalog)
    try:
        helper.inspect(root,now=now)
    except helper.AuditError as exc:
        assert str(exc)=="LOCALIZATION_SNAPSHOT_NOT_CURRENT"
    else:
        raise AssertionError("different source snapshot incorrectly classified")
    _,cache["sourceCatalogSha256"]=m.pilot.load_catalog(source)
    m.pilot.save(private/"candidates.json",cache)
    assert helper.inspect(root,now=now)["totals"]==report["totals"]
print("PASS read-only localization receipt: aggregate classifications, snapshot mismatch and price-only reuse")
