#!/usr/bin/env python3
"""Read-only inventory of every current candidate, without provider calls."""
import argparse
import collections
import hashlib
import importlib.util
import json
import re
from pathlib import Path
HERE=Path(__file__).resolve().parent
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,HERE/path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module
pilot=load("google_pilot","sevelora-google-pilot.py")
guard=load("guard","sevelora-translation-integrity.py")

def audit(catalog, cache):
    if (cache.get("schema")!=1 or cache.get("mode")!=pilot.MODE
            or cache.get("sourceLanguage")!="pt-PT"
            or cache.get("production_authorized") is not False
            or not isinstance(cache.get("entries"),dict)):
        raise ValueError("invalid_candidate_cache")
    ids={p["id"] for p in catalog["products"]}
    entries=cache["entries"]
    counts={lang:collections.Counter() for lang in pilot.LANGS}
    issues=[]
    field_hashes={"matched":0,"mismatched":0,"missing":0}
    for p in catalog["products"]:
        pid=p["id"]
        e=entries.get(pid,{})
        for lang in pilot.LANGS:
            pair={}
            flags=[]
            for field in pilot.FIELDS:
                value=e.get("translations",{}).get(lang,{}).get(field,{})
                source=p[field]
                text=value.get("text")
                expected_hash=pilot.digest([p["brand"],source])
                observed_hash=value.get("sourceHash")
                field_hashes["matched" if observed_hash==expected_hash else "missing" if observed_hash is None else "mismatched"]+=1
                if observed_hash!=expected_hash or not isinstance(text,str) or not text.strip():
                    counts[lang]["missing_or_stale_fields"]+=1
                    flags.append(field+":missing_or_stale")
                    continue
                counts[lang]["present_fields"]+=1
                pair[field]=text
                reasons=[]
                limit=500 if field=="name" else 12000
                if len(text)>limit or re.search(r"[\x00-\x1f\x7f<>]",text):reasons.append("text_integrity")
                if guard.numbers(source)!=guard.numbers(text):reasons.append("numeric")
                if guard.reference_sequence(source)!=guard.reference_sequence(text):reasons.append("reference")
                try:
                    if guard.trademark_sequence(source,p["brand"])!=guard.trademark_sequence(text,p["brand"]):reasons.append("trademark")
                except ValueError:reasons.append("ambiguous_brand")
                if not guard.brand_occurrences_preserved(source,text,p["brand"]):reasons.append("brand")
                if guard.preserve_brand_spelling(source,text,p["brand"])!=text:reasons.append("brand_spelling")
                if field=="description" and source.strip().casefold()==text.strip().casefold():reasons.append("unchanged_description")
                if field=="description" and len(source)>200 and len(text)<len(source)*0.45:reasons.append("possible_truncation")
                if value.get("status")=="review_required":reasons.append("pilot_review_flag")
                if reasons:
                    counts[lang]["flagged_fields"]+=1
                    for reason in reasons:
                        counts[lang]["reason_"+reason]+=1
                        flags.append(field+":"+reason)
                else:counts[lang]["structurally_clean_fields"]+=1
            if len(pair)==2:counts[lang]["complete_pairs"]+=1
            if len(pair)==2 and not flags and guard.valid_pair(p,pair):counts[lang]["structurally_clean_pairs"]+=1
            else:
                counts[lang]["review_pairs"]+=1
                issues.append({"id":pid,"language":lang,"sourceHash":guard.source_hash(p),"reasons":flags or ["pair_guard"]})
    return {"products":len(ids),"expected_fields":len(ids)*8,
            "source_field_hash_comparison":field_hashes,
            "stale_or_retired_entries":len(set(entries)-ids),
            "languages":{k:dict(v) for k,v in counts.items()},
            "semantic_review":"not_performed","production_authorized":False}, issues

def classify_snapshot(snapshot_matches, comparison, expected_fields):
    if snapshot_matches:return "identical_snapshot"
    if comparison["matched"]==expected_fields:return "non_text_or_metadata_change"
    return "source_text_changed_or_missing"

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("catalog",type=Path);ap.add_argument("cache",type=Path)
    ap.add_argument("--private-report",type=Path)
    args=ap.parse_args()
    c,sha=pilot.load_catalog(args.catalog)
    if args.cache.stat().st_size>32*1024*1024:raise ValueError("cache_too_large")
    raw=args.cache.read_bytes();cache=json.loads(raw)
    result,issues=audit(c,cache)
    result["source_snapshot_matches"]=cache.get("sourceCatalogSha256")==sha
    hashes=result["source_field_hash_comparison"]
    result["global_hash_mismatch_classification"]=classify_snapshot(
        result["source_snapshot_matches"],hashes,result["expected_fields"])
    result["cache_sha256"]=hashlib.sha256(raw).hexdigest()
    result["source_sha256"]=sha
    if args.private_report:pilot.save(args.private_report,{"summary":result,"issues":issues})
    print("GOOGLE_CACHE_INTEGRITY="+json.dumps(result,sort_keys=True),flush=True)

if __name__=="__main__":
    try:main()
    except Exception:raise SystemExit("CACHE_AUDIT_FAILED (no private content in logs)")
