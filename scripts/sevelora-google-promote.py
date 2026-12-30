#!/usr/bin/env python3
"""Build a Core-compatible approved text sidecar. Never approve machine output."""
import argparse
import hashlib
import importlib.util
import json
import re
from pathlib import Path
from sevelora_google_core import content_localization as core
HERE=Path(__file__).resolve().parent
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,HERE/path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module
returns=load("returns","sevelora-google-returns.py")
pilot=load("pilot","sevelora-google-pilot.py")
guard=load("guard","sevelora-translation-integrity.py")
PROFILE={"mode":"translated_overlay","source_language":"pt-PT","target_languages":["es","en","fr","de"],
         "fields":{"name":500,"description":12000},"max_items":300}
SITE="sevelora"
ENGINE="google-languageapp:pt-v1:guard-v1:core-c0c60bd0"
MODE="google-languageapp-approved-v1"
# Only literal numeric comparisons with known units are converted to words.
# HTML and all other angle-bracket constructs remain invalid.
COMPARE=re.compile(r"(?<!\S)([<>])(?=\s+\d+(?:[.,]\d+)?\s*(?:dB|cm|mm|mL|ml|kg|g|Hz|V|W)\b)")
COMPARISONS={"pt-PT":("inferior a","superior a"),"es":("inferior a","superior a"),
             "en":("less than","greater than"),"fr":("inférieur à","supérieur à"),"de":("weniger als","mehr als")}
def plain(text,lang):
    return COMPARE.sub(lambda m:COMPARISONS[lang][0 if m.group(1)=="<" else 1],text)

def project(p):
    return {"id":p["id"],"text":{f:plain(p[f],"pt-PT") for f in pilot.FIELDS},"protected":[p["brand"]]}
def pair_hash(pair):
    return pilot.digest([pair[f] for f in pilot.FIELDS])
def accepted(p,pair,lang):
    try:
        if not isinstance(pair,dict) or set(pair)!=set(pilot.FIELDS):return False
        if not all(isinstance(pair[f],str) and plain(pair[f],lang)==pair[f] for f in pilot.FIELDS):return False
        if not guard.valid_pair(p,pair):return False
        if not all(guard.preserve_brand_spelling(p[f],pair[f],p["brand"])==pair[f] for f in pilot.FIELDS):return False
        return core.valid_pair(PROFILE,project(p),pair)
    except (ValueError,TypeError,KeyError):return False

def decisions(review):
    if not review:return {}
    if (review.get("schema")!=1 or review.get("engine")!=ENGINE
            or review.get("production_authorized") is not True
            or not isinstance(review.get("reviewedBy"),str) or not review["reviewedBy"].strip()
            or not isinstance(review.get("approvals"),list) or len(review["approvals"])>1200):
        raise ValueError("review_manifest_invalid")
    out={}
    for row in [*review["approvals"],*returns.proofs(review)]:
        key=(row.get("id"),row.get("language"))
        if key in out or not isinstance(key[0],str) or key[1] not in pilot.LANGS or row.get("decision")!="approved" or row.get("reviewedFields")!=list(pilot.FIELDS):
            raise ValueError("review_decision_invalid")
        out[key]=row
    return out

def editorial_source(p,review):
    corrections=review.get("sourceCorrections",{}) if isinstance(review,dict) else {}
    if not isinstance(corrections,dict) or len(corrections)>300:
        raise ValueError("invalid_editorial_sources")
    entry=corrections.get(p["id"])
    if entry is None:return p
    if not isinstance(entry,dict) or set(entry)!={"rawSourceHash","proposedSourceHash","source"}:
        raise ValueError("invalid_editorial_source")
    q=entry["source"]
    if (entry["rawSourceHash"]!=guard.source_hash(p) or not isinstance(q,dict)
            or set(q)!={"id","name","description","brand"}
            or q["id"]!=p["id"] or q["brand"]!=p["brand"]
            or entry["proposedSourceHash"]!=guard.source_hash(q)):
        # A changed supplier text invalidates the correction, never repoint it.
        return p
    core.source_hash(PROFILE,project(q))
    return q

def candidate(p,cache,lang):
    e=cache.get("entries",{}).get(p["id"],{})
    values=e.get("translations",{}).get(lang,{})
    result={}
    for f in pilot.FIELDS:
        item=values.get(f,{})
        if item.get("sourceHash")!=pilot.digest([p["brand"],p[f]]) or not isinstance(item.get("text"),str) or not item["text"].strip():return None
        result[f]=item["text"]
    return result

def build(catalog,cache,review,previous=None,*,require_complete=True):
    if cache.get("mode")!=pilot.MODE or cache.get("production_authorized") is not False or cache.get("schema")!=1:
        raise ValueError("candidate_cache_invalid")
    reviewed=decisions(review)
    compatible=(isinstance(previous,dict) and previous.get("schema")==1 and previous.get("site")==SITE
                and previous.get("engine")==ENGINE and previous.get("profileHash")==core.profile_hash(PROFILE)
                and previous.get("mode")==MODE and previous.get("production_authorized") is True
                and previous.get("initial_full_approval") is True and isinstance(previous.get("entries"),dict))
    if not require_complete and not compatible:raise ValueError("initial_complete_approval_required")
    entries={};pending=[];reused=0;new=0
    for p in catalog["products"]:
        pid=p["id"];q=editorial_source(p,review);raw_hash=guard.source_hash(p);corrected_hash=guard.source_hash(q)
        try:source_hash=core.source_hash(PROFILE,project(q))
        except ValueError:
            pending.extend([[pid,l] for l in pilot.LANGS]);continue
        row={"sourceHash":source_hash,"rawSourceHash":raw_hash,"translations":{}}
        if q is not p:row.update({"correctedSourceHash":corrected_hash,"editorialSource":dict(q)})
        prior=previous["entries"].get(pid,{}) if compatible else {}
        for lang in pilot.LANGS:
            decision=reviewed.get((pid,lang))
            inputs=cache.get("entries",{}).get(pid,{}).get("translations",{}).get(lang,{})
            if any("returnDecision" in inputs.get(f,{}) for f in pilot.FIELDS):
                # These are previously published targets, not provider outputs.
                # Independently recheck every decision on every run. Do not
                # let previous-overlay reuse override withdrawal or a hold.
                target=candidate(p,cache,lang)
                if (compatible and [pid,lang] not in previous.get("reviewRequired",[])
                        and p.get("inStock") is True and target and decision
                        and decision.get("sourceHash")==corrected_hash
                        and decision.get("rawSourceHash",corrected_hash)==raw_hash
                        and decision.get("targetHash")==pair_hash(target)
                        and decision.get("text",target)==target and accepted(q,target,lang)
                        and all(inputs[f].get("returnDecision")==returns.fingerprint(decision,target) for f in pilot.FIELDS)):
                    row["translations"][lang]=target;reused+=1;continue
                pending.append([pid,lang]);continue
            # Detached proofs may only verify previously published archive
            # entries with the original approval fingerprint on both fields.
            if isinstance(decision,returns.Detached):decision=None
            if decision and decision.get("sourceHash")==corrected_hash and decision.get("rawSourceHash",raw_hash)==raw_hash:
                original=candidate(p,cache,lang)
                if original and decision.get("candidateHash")==pair_hash(original):
                    proposed=decision.get("text",{f:plain(original[f],lang) for f in pilot.FIELDS})
                    if decision.get("targetHash")==pair_hash(proposed) and accepted(q,proposed,lang):
                        row["translations"][lang]=proposed;new+=1;continue
            if (prior.get("rawSourceHash")==raw_hash and prior.get("sourceHash")==source_hash
                    and [pid,lang] not in previous.get("reviewRequired",[]) and accepted(q,prior.get("translations",{}).get(lang),lang)
                    and prior.get("correctedSourceHash")==row.get("correctedSourceHash")):
                row["translations"][lang]=prior["translations"][lang];reused+=1;continue
            pending.append([pid,lang])
        entries[pid]=row
    if require_complete and (pending or len(catalog["products"])!=300):raise ValueError("full_semantic_approval_not_demonstrated")
    return {"schema":1,"site":SITE,"engine":ENGINE,"profileHash":core.profile_hash(PROFILE),"mode":MODE,
            "production_authorized":True,"initial_full_approval":True,"entries":entries,"reviewRequired":pending}, {
            "products":len(catalog["products"]),"approved_pairs":new+reused,"reused_pairs":reused,"newly_approved_pairs":new,"pending_pairs":len(pending)}

def read(path,optional=False):
    if not path.exists() and optional:return {}
    if path.is_symlink() or not path.is_file() or path.stat().st_size>32*1024*1024:raise ValueError("unsafe_input")
    return json.loads(path.read_bytes())

def publish(source,cache_path,review_path,output,require_complete):
    if output.resolve() in (source.resolve(),cache_path.resolve(),review_path.resolve()):raise ValueError("unsafe_output")
    with pilot.exclusive_cache(output):
        catalog,sha=pilot.load_catalog(source)
        cache=read(cache_path)
        review=read(review_path,True)
        previous=read(output,True)
        overlay,report=build(catalog,cache,review,previous,require_complete=require_complete)
        if hashlib.sha256(source.read_bytes()).hexdigest()!=sha:raise ValueError("source_changed_restart")
        pilot.save(output,overlay)
        print("GOOGLE_APPROVED_OVERLAY="+json.dumps(report,sort_keys=True),flush=True)
        return report
def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("source",type=Path);ap.add_argument("cache",type=Path);ap.add_argument("review",type=Path);ap.add_argument("output",type=Path)
    ap.add_argument("--incremental",action="store_true",help="Only after a complete initial approved overlay exists")
    ap.add_argument("--publish",action="store_true",required=True)
    args=ap.parse_args()
    publish(args.source,args.cache,args.review,args.output,not args.incremental)
if __name__=="__main__":
    try:main()
    except Exception:raise SystemExit("APPROVED_OVERLAY_REFUSED (no private content in logs)")
