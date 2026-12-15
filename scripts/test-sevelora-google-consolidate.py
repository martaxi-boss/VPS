#!/usr/bin/env python3
import importlib.util
from pathlib import Path
spec=importlib.util.spec_from_file_location("consolidate",Path(__file__).with_name("sevelora-google-consolidate.py"))
c=importlib.util.module_from_spec(spec);spec.loader.exec_module(c)
m=c.m
p={"id":"10001","name":"MARCA artigo 20 cm","description":"Marca: medida 20 cm.","brand":"Marca"}
catalog={"products":[p]}
cache,jobs,_=m.pilot.make_plan(catalog,{})
for batch in m.pilot.batches(jobs):
    m.pilot.apply_result(cache,batch,{"results":[{"id":j["id"],"text":"MARCA item 20 cm" if j["field"]=="name" else "Marca: length 20 cm."} for j in batch]})
value=cache["entries"][p["id"]]["translations"]["en"]["description"]
value["text"]="Other: length 40 cm."
repair={"schema":1,"mode":"google-protected-repair-pilot-v1","semantic_review":"not_performed","production_authorized":False,
        "results":[{"id":p["id"],"language":"en","field":"description","sourceHash":value["sourceHash"],
          "originalTargetHash":m.pilot.digest(value["text"]),"after_structural":True,"candidate":"Marca: length 20 cm."}]}
r=c.consolidate(catalog,cache,repair)
assert r["summary"]["en"]["recovered_by_existing_alternative"]==1
assert r["summary"]["en"]["consolidated_structural_pass"]==1
assert r["production_authorized"] is False
assert all(x["decision"]=="review_pending" for x in r["records"])
assert value["text"]=="Other: length 40 cm."
repair["results"][0]["originalTargetHash"]="0"*64
r=c.consolidate(catalog,cache,repair)
assert r["summary"]["en"]["structural_review"]==1
assert "numeric_values" in next(x for x in r["records"] if x["language"]=="en")["reasons"]
p["description"]="Marca: medida 50 cm."
r=c.consolidate(catalog,cache,repair)
assert all(x["missing_or_stale_pairs"]==1 for x in r["summary"].values())
print("PASS existing alternatives only, exact candidate binding, combined guards, stale rejection, zero approval and no provider calls")

# A private editorial draft is an additional review option, never a shortcut
# around source, candidate, final text or editorial approval checks.
import copy
import hashlib
p["description"]="Marca: medida 20 cm."
cache["sourceCatalogSha256"]="1"*64
package={"schema":1,"mode":"google-editorial-review-draft-v1","engine":m.ENGINE,
         "sourceCatalogSha256":cache["sourceCatalogSha256"],
         "originalCacheSha256":hashlib.sha256(m.pilot.encode(cache)).hexdigest(),
         "production_authorized":False,"semantic_review":"partial_not_complete",
         "semantic_approvals":0,"records":[]}
for lang in m.pilot.LANGS:
    original=m.candidate(p,cache,lang)
    proposed=dict(original)
    if lang=="en":proposed["description"]="Marca: length 20 cm."
    package["records"].append({"id":p["id"],"language":lang,"sourceHash":m.guard.source_hash(p),
        "candidateHash":m.pair_hash(original),"proposedTargetHash":m.pair_hash(proposed),
        "proposedText":proposed,"decision":"review_pending"})
r=c.consolidate(catalog,cache,repair,package)
en=next(x for x in r["records"] if x["language"]=="en")
assert en["status"]=="structural_review"
assert en["editorialAlternative"]["combinedGuardPass"] is True
assert en["editorialAlternative"]["changedFields"]==["description"]
assert r["summary"]["en"]["editorial_additional_review_option"]==1
assert r["production_authorized"] is False
assert value["text"]=="Other: length 40 cm."
def rejects(change):
    bad=copy.deepcopy(package);change(bad)
    try:c.consolidate(catalog,cache,repair,bad)
    except ValueError:return
    raise AssertionError("invalid editorial package accepted")
rejects(lambda d:d.update(production_authorized=True))
rejects(lambda d:d.update(semantic_approvals=1))
rejects(lambda d:d.update(sourceCatalogSha256="2"*64))
rejects(lambda d:d.update(originalCacheSha256="0"*64))
rejects(lambda d:d["records"].pop())
rejects(lambda d:d["records"].__setitem__(1,dict(d["records"][0])))
rejects(lambda d:d["records"][0].update(sourceHash="0"*64))
rejects(lambda d:d["records"][0].update(candidateHash="0"*64))
rejects(lambda d:d["records"][0].update(proposedTargetHash="0"*64))
rejects(lambda d:d["records"][0].update(decision="approved"))
def markup(d):
    row=d["records"][0];row["proposedText"]["description"]="<script>invalid</script>"
    row["proposedTargetHash"]=m.pair_hash(row["proposedText"])
rejects(markup)
print("PASS private editorial draft identity, tamper rejection, separate review option, zero approval")

# Source corrections are a separate hash-bound diagnostic, not source adoption.
package["sourceWorkbookSha256"]="3"*64
corrected=dict(p);corrected["description"]="Marca: medida 25 cm."
preview={"schema":1,"mode":"private-source-correction-preview-v1",
         "sourceWorkbookSha256":package["sourceWorkbookSha256"],
         "originalCacheSha256":package["originalCacheSha256"],"production_authorized":False,
         "semantic_approvals":0,"source_records":[{"id":p["id"],"rawSourceHash":m.guard.source_hash(p),
             "proposedSourceHash":m.guard.source_hash(corrected),"proposedSource":corrected}],
         "records":[],"factual_publication_blockers":[{"id":p["id"],"status":"withheld_pending_supplier_confirmation"}]}
for row in package["records"]:
    pair=dict(row["proposedText"]);pair["description"]="Marca: length 25 cm."
    preview["records"].append({"id":p["id"],"language":row["language"],"rawSourceHash":row["sourceHash"],
        "rawCandidateHash":row["candidateHash"],"proposedSourceHash":m.guard.source_hash(corrected),
        "proposedText":pair,"proposedTargetHash":m.pair_hash(pair),"decision":"review_pending"})
raw_before=m.pilot.encode(catalog);cache_before=m.pilot.encode(cache)
r=c.validate_source_preview(catalog,cache,package,preview)
assert all(x["preview_pass"]==1 for x in r["languages"].values())
draft=c.stage_editorial_review(catalog,cache,package,preview)
assert draft["production_authorized"] is False and draft["semantic_approvals"]==0
assert len(draft["proposedApprovals"])==4
assert draft["sourceCorrections"][p["id"]]["source"]==corrected
assert all(row["decision"]=="review_pending" and row["reviewedFields"]==[] for row in draft["proposedApprovals"])
assert r["source_changes_adopted"] is False and r["production_authorized"] is False and r["semantic_approvals"]==0
assert r["factual_confirmation_pending"]==[p["id"]] and all(x["decision"]=="review_pending" for x in r["records"])
assert m.pilot.encode(catalog)==raw_before and m.pilot.encode(cache)==cache_before
def reject_preview(change):
    bad=copy.deepcopy(preview);change(bad)
    try:c.validate_source_preview(catalog,cache,package,bad)
    except ValueError:return
    raise AssertionError("invalid source preview accepted")
reject_preview(lambda d:d.update(production_authorized=True))
reject_preview(lambda d:d.update(semantic_approvals=1))
reject_preview(lambda d:d.update(sourceWorkbookSha256="4"*64))
reject_preview(lambda d:d["source_records"][0].update(rawSourceHash="0"*64))
reject_preview(lambda d:d["source_records"][0].update(proposedSourceHash="0"*64))
reject_preview(lambda d:d["records"].pop())
reject_preview(lambda d:d["records"][0].update(rawCandidateHash="0"*64))
reject_preview(lambda d:d["records"][0].update(proposedTargetHash="0"*64))
reject_preview(lambda d:d["records"][0].update(decision="approved"))
reject_preview(lambda d:d["records"].__setitem__(1,dict(d["records"][0])))
bad=copy.deepcopy(preview)
row=bad["records"][0];row["proposedText"]["description"]="Marca: length 50 cm."
row["proposedTargetHash"]=m.pair_hash(row["proposedText"])
row["previewFlags"]=[] # untrusted label must not force a pass
r=c.validate_source_preview(catalog,cache,package,bad)
assert r["languages"][row["language"]]["preview_pending"]==1
assert all(x["decision"]=="review_pending" for x in r["records"])
print("PASS source preview binding, missing language rejection, recomputed guards, unresolved facts and no source adoption")
