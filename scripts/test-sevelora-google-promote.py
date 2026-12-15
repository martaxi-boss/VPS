#!/usr/bin/env python3
import copy
import importlib.util
from pathlib import Path
spec=importlib.util.spec_from_file_location("promote",Path(__file__).with_name("sevelora-google-promote.py"))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
p={"id":"10001","name":"Marca artigo","description":"Marca: ruído < 60 dB.","brand":"Marca","price":20}
c={"products":[p]}
cache,jobs,_=m.pilot.make_plan(c,{})
for j in jobs:
    text="Marca article" if j["field"]=="name" else "Marca: noise < 60 dB."
    m.pilot.apply_result(cache,[j],{"results":[{"id":j["id"],"text":text}]})
assert m.project(p)["text"]["description"]=="Marca: ruído inferior a 60 dB."
assert m.plain("A < 60 dB","en")=="A less than 60 dB"
assert m.plain("<script>","en")=="<script>"
try:m.build(c,cache,{},require_complete=True);raise AssertionError("unapproved publication")
except ValueError:pass
# A private approval is bound to the exact original/corrected field content.
approvals=[]
for lang in m.pilot.LANGS:
    raw=m.candidate(p,cache,lang);pair={f:m.plain(raw[f],lang) for f in m.pilot.FIELDS}
    approvals.append({"id":p["id"],"language":lang,"sourceHash":m.guard.source_hash(p),"candidateHash":m.pair_hash(raw),
                      "targetHash":m.pair_hash(pair),"reviewedFields":["name","description"],"decision":"approved"})
manifest={"schema":1,"engine":m.ENGINE,"production_authorized":True,"reviewedBy":"synthetic fixture only","approvals":approvals}
# Incremental mode requires a prior initial complete approved overlay.
previous={"schema":1,"site":m.SITE,"engine":m.ENGINE,"profileHash":m.core.profile_hash(m.PROFILE),"mode":m.MODE,
          "production_authorized":True,"initial_full_approval":True,"entries":{},"reviewRequired":[]}
overlay,report=m.build(c,cache,manifest,previous,require_complete=False)
assert report["approved_pairs"]==4 and not overlay["reviewRequired"]
changed=copy.deepcopy(c);changed["products"][0]["price"]=40
overlay2,report=m.build(changed,cache,{},overlay,require_complete=False)
assert report["reused_pairs"]==4
changed["products"][0]["description"]="Marca: ruído < 40 dB."
overlay2,report=m.build(changed,cache,{},overlay,require_complete=False)
assert report["approved_pairs"]==0 and report["pending_pairs"]==4
assert not overlay2["entries"][p["id"]]["translations"]
bad=copy.deepcopy(manifest);bad["approvals"][0]["targetHash"]="0"*64
overlay2,report=m.build(c,cache,bad,previous,require_complete=False)
assert report["approved_pairs"]==3 and report["pending_pairs"]==1
print("PASS source/candidate/target bound review, Core schema, safe comparisons, no unapproved publication, price reuse and stale fallback")

# R9-style corrected source: preserve raw supplier identity and reuse raw candidates.
q={**p,"name":"Marca artigo novo"}
corrected={k:q[k] for k in ("id","name","description","brand")}
review=copy.deepcopy(manifest)
review["sourceCorrections"]={p["id"]:{"rawSourceHash":m.guard.source_hash(p),
    "proposedSourceHash":m.guard.source_hash(q),"source":corrected}}
for decision in review["approvals"]:
    lang=decision["language"]
    raw=m.candidate(p,cache,lang)
    target={"name":"Marca new article","description":m.plain(raw["description"],lang)}
    decision.update({"sourceHash":m.guard.source_hash(q),"rawSourceHash":m.guard.source_hash(p),
                     "candidateHash":m.pair_hash(raw),"targetHash":m.pair_hash(target),"text":target})
editorial,stats=m.build(c,cache,review,previous,require_complete=False)
assert stats["approved_pairs"]==4
assert editorial["entries"][p["id"]]["editorialSource"]==corrected
assert editorial["entries"][p["id"]]["rawSourceHash"]==m.guard.source_hash(p)
assert editorial["entries"][p["id"]]["correctedSourceHash"]==m.guard.source_hash(q)
priced=copy.deepcopy(c);priced["products"][0]["price"]=90
reused,stats=m.build(priced,cache,review,editorial,require_complete=False)
assert stats["approved_pairs"]==4 and not reused["reviewRequired"]
stale=copy.deepcopy(c);stale["products"][0]["name"]="Marca outra origem"
blocked,stats=m.build(stale,cache,review,editorial,require_complete=False)
assert stats["approved_pairs"]==0 and stats["pending_pairs"]==4
assert "editorialSource" not in blocked["entries"][p["id"]]
print("PASS editorial source persists across price updates; changed supplier text invalidates all approvals")
