#!/usr/bin/env python3
"""Build a private review queue; no translation calls or semantic approval."""
import argparse
import collections
import hashlib
import importlib.util
import json
from pathlib import Path
HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("promote",HERE/"sevelora-google-promote.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

def format_only(p,field,lang,target):
    source=p[field];brand=p["brand"];changes=[]
    before=target
    # A mathematical comparison is not HTML. Never normalize other markup.
    ss=[x.group(1) for x in m.COMPARE.finditer(source)]
    ts=[x.group(1) for x in m.COMPARE.finditer(target)]
    if ss and ss==ts:
        candidate=m.plain(target,lang)
        if candidate!=target:target=candidate;changes.append("literal_comparison")
    # Only existing unambiguous full brand terms may change capitalization.
    if (m.guard.brand_count(source,brand,"raw")==m.guard.brand_count(source,brand,"term")
            and m.guard.brand_count(target,brand,"raw")==m.guard.brand_count(target,brand,"term")
            and m.guard.brand_count(source,brand,"term")==m.guard.brand_count(target,brand,"term")>0):
        normalized=m.guard.preserve_brand_spelling(source,target,brand)
        if normalized and normalized!=target and normalized.casefold()==target.casefold():
            target=normalized;changes.append("existing_brand_case")
    return target,changes

def build(catalog,cache,repair):
    alternatives={}
    if (repair.get("mode")!="google-protected-repair-pilot-v1" or repair.get("production_authorized") is not False):
        raise ValueError("invalid_repair_evidence")
    for row in repair["results"]:
        key=(row["id"],row["language"],row["field"])
        if key in alternatives:raise ValueError("duplicate_repair")
        if row.get("after_structural") is True and isinstance(row.get("candidate"),str):
            alternatives[key]=row
    records=[];counts={l:collections.Counter() for l in m.pilot.LANGS}
    for p in catalog["products"]:
        pid=p["id"]
        for lang in m.pilot.LANGS:
            original=m.candidate(p,cache,lang)
            if original is None:
                counts[lang]["missing_pairs"]+=1;continue
            pair={};edits={};options={}
            for f in m.pilot.FIELDS:
                value=original[f];text,changes=format_only(p,f,lang,value)
                pair[f]=text
                if changes:
                    edits[f]=changes;counts[lang]["format_proposals"]+=1
                alt=alternatives.get((pid,lang,f))
                if (alt and alt.get("sourceHash")==m.pilot.digest([p["brand"],p[f]])
                        and alt.get("originalTargetHash")==m.pilot.digest(value)
                        and m.guard.safe_translation(p[f],alt["candidate"],p["brand"],500 if f=="name" else 12000)):
                    options[f]=alt["candidate"];counts[lang]["protected_alternatives"]+=1
            base=m.accepted(p,original,lang)
            fixed=m.accepted(p,pair,lang)
            if base:counts[lang]["original_combined_guard_pass"]+=1
            if fixed:counts[lang]["format_combined_guard_pass"]+=1
            else:counts[lang]["still_flagged_pairs"]+=1
            if fixed and not base:counts[lang]["format_recovered_pairs"]+=1
            row={"id":pid,"language":lang,"sourceHash":m.guard.source_hash(p),
                 "candidateHash":m.pair_hash(original),"decision":"review_pending",
                 "combined_guard_pass_after_format":fixed,"format_changes":edits}
            if edits:row["format_proposed_text"]=pair
            if options:row["protected_alternatives"]=options
            records.append(row)
    result={"schema":1,"mode":"google-review-proposals-v1","production_authorized":False,
            "semantic_review":"not_performed","engine":m.ENGINE,"records":records,
            "summary":{l:dict(c) for l,c in counts.items()}}
    return result

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("source",type=Path);ap.add_argument("cache",type=Path)
    ap.add_argument("repair",type=Path);ap.add_argument("output",type=Path)
    a=ap.parse_args()
    c,sha=m.pilot.load_catalog(a.source)
    raw=a.cache.read_bytes();repair_raw=a.repair.read_bytes()
    cache=json.loads(raw);repair=json.loads(repair_raw)
    if sha!="4f8c553bf77321a098d439af56f5f8b98dd38f48a1c2c3382275872a1b0bd88f" or hashlib.sha256(raw).hexdigest()!="476abb0cd72ba09926ede730e2863f9f2cc226580ae1f5cf04ade7a26db7bc98":raise ValueError("snapshot_changed")
    if a.output.resolve() in (a.source.resolve(),a.cache.resolve(),a.repair.resolve()):raise ValueError("unsafe_output")
    with m.pilot.exclusive_cache(a.output):
        report=build(c,cache,repair)
        report.update({"sourceCatalogSha256":sha,"originalCacheSha256":hashlib.sha256(raw).hexdigest(),"repairSha256":hashlib.sha256(repair_raw).hexdigest()})
        if a.output.exists():
            old=m.read(a.output)
            if old!=report:raise ValueError("review_proposals_already_exist")
        else:m.pilot.save(a.output,report)
        assert hashlib.sha256(a.source.read_bytes()).hexdigest()==sha and a.cache.read_bytes()==raw and a.repair.read_bytes()==repair_raw
    print("GOOGLE_PRIVATE_REVIEW_PROPOSALS="+json.dumps({"pairs":len(report["records"]),"languages":report["summary"],"semantic_approvals":0,"production_authorized":False},sort_keys=True),flush=True)
if __name__=="__main__":
    try:main()
    except Exception:raise SystemExit("REVIEW_PROPOSAL_STOPPED (original data unchanged)")
