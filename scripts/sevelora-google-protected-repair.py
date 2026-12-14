#!/usr/bin/env python3
"""Bounded protected-literal Google retry. Original cache is never overwritten."""
import argparse
import hashlib
import importlib.util
import json
import os
import re
from collections import Counter
from pathlib import Path
HERE=Path(__file__).resolve().parent
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,HERE/path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module
pilot=load("pilot","sevelora-google-pilot.py")
guard=load("guard","sevelora-translation-integrity.py")
COHORT=(("9024213","es","name"),("9026139","en","name"),("9036410","fr","name"),("9024213","de","name"),
        ("9022367","en","description"),("9026122","en","description"),("9015020","fr","description"),
        ("9024213","fr","description"),("9031068","de","description"),("9011290","de","description"),
        ("26520","es","description"),("9007174","es","description"))
MARKER=re.compile(r"\[\[\s*(ZXQ[A-Z]{2})\s*\]\]",re.I)
CODE=re.compile(r"(?<!\w)(?=[A-Za-z0-9+./-]*[A-Za-z])(?=[A-Za-z0-9+./-]*\d)[A-Za-z0-9]+(?:[./+-][A-Za-z0-9]+)*(?!\w)")
NUMBER=re.compile(r"\d{1,3}(?:[ .\u00a0\u202f]\d{3})+(?:,\d+)?|\d+(?:[.,]\d+)*")
def mask(source,brand):
    if re.search(r"ZXQ[A-Z]{2}",source,re.I):raise ValueError("reserved_marker")
    spans=[m.span() for m in guard.brand_spans(source,brand,"term")]
    spans.extend(m.span() for m in CODE.finditer(source))
    spans.extend(m.span() for m in NUMBER.finditer(source))
    if not spans:raise ValueError("no_protected_literal")
    merged=[]
    for a,b in sorted(spans):
        if merged and a<merged[-1][1]:merged[-1]=(merged[-1][0],max(merged[-1][1],b))
        else:merged.append((a,b))
    if len(merged)>676:raise ValueError("marker_budget")
    pieces=[];tokens={};pos=0
    for i,(a,b) in enumerate(merged):
        key="ZXQ"+chr(65+i//26)+chr(65+i%26)
        tokens[key]=source[a:b];pieces.extend((source[pos:a],"[["+key+"]]"));pos=b
    pieces.append(source[pos:])
    result="".join(pieces)
    if pilot.units(result)>5000:raise ValueError("masked_source_too_long")
    return result,tokens

def restore(text,tokens):
    observed=[m.group(1).upper() for m in MARKER.finditer(text)]
    if Counter(observed)!=Counter(tokens.keys()):raise ValueError("marker_roundtrip")
    clean=MARKER.sub(lambda m:tokens[m.group(1).upper()],text)
    if re.search(r"ZXQ[A-Z]{2}",clean,re.I):raise ValueError("marker_residue")
    return clean

def strict_field(source,text,brand,field):
    return (guard.safe_translation(source,text,brand,500 if field=="name" else 12000)
            and guard.preserve_brand_spelling(source,text,brand)==text
            and (field!="description" or source.casefold().strip()!=text.casefold().strip()))

def run(catalog,cache,call,checkpoint):
    products={p["id"]:p for p in catalog["products"]}
    jobs=[];meta={};report={"schema":1,"mode":"google-protected-repair-pilot-v1",
                            "production_authorized":False,"semantic_review":"not_performed","results":[]}
    counts=Counter()
    for pid,lang,field in COHORT:
        p=products[pid];source=p[field];value=cache["entries"][pid]["translations"][lang][field]
        if value["sourceHash"]!=pilot.digest([p["brand"],source]):raise ValueError("stale_candidate")
        masked,tokens=mask(source,p["brand"])
        jid=pilot.digest([pid,lang,field,value["sourceHash"],"protected-pilot-v1"])
        jobs.append({"id":jid,"lang":lang,"text":masked})
        meta[jid]=(p,lang,field,value,tokens)
    for batch in pilot.batches(jobs):
        result=call(batch)
        expected={j["id"] for j in batch};seen=set()
        for row in result["results"]:
            jid=row["id"]
            if jid not in expected or jid in seen or not isinstance(row.get("text"),str):raise ValueError("invalid_response")
            seen.add(jid);p,lang,field,value,tokens=meta[jid]
            source=p[field];before=strict_field(source,value["text"],p["brand"],field)
            try:
                translated=restore(row["text"],tokens)
                after=strict_field(source,translated,p["brand"],field)
                status="structural_pass" if after else "structural_review"
            except ValueError:
                translated=None;after=False;status="marker_rejected"
            record={"id":p["id"],"language":lang,"field":field,"sourceHash":value["sourceHash"],
                    "originalTargetHash":pilot.digest(value["text"]),"before_structural":before,
                    "after_structural":after,"status":status}
            if translated is not None:record["candidate"]=translated
            report["results"].append(record);counts[status]+=1
            if after and not before:counts["recovered_structural_fields"]+=1
        checkpoint(report)
        if seen!=expected or result.get("interrupted") is True:raise RuntimeError("partial_pilot")
    return counts

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("catalog",type=Path);ap.add_argument("cache",type=Path);ap.add_argument("output",type=Path)
    args=ap.parse_args()
    if args.output.exists() or args.output.is_symlink() or args.output.resolve() in (args.catalog.resolve(),args.cache.resolve()):raise ValueError("unsafe_output")
    c,sha=pilot.load_catalog(args.catalog)
    raw=args.cache.read_bytes()
    if sha!="4f8c553bf77321a098d439af56f5f8b98dd38f48a1c2c3382275872a1b0bd88f" or hashlib.sha256(raw).hexdigest()!="476abb0cd72ba09926ede730e2863f9f2cc226580ae1f5cf04ade7a26db7bc98":raise ValueError("unexpected_source_snapshot")
    cache=json.loads(raw)
    url=os.environ["SEVELORA_GOOGLE_URL"];secret=os.environ["SEVELORA_SECRET"]
    counts=run(c,cache,lambda jobs:pilot.call_google(url,secret,jobs),lambda data:pilot.save(args.output,data))
    print("GOOGLE_PROTECTED_REPAIR="+json.dumps({"cohort":len(COHORT),"counts":dict(counts),"semantic_review":"not_performed","production_authorized":False},sort_keys=True),flush=True)
if __name__=="__main__":
    try:main()
    except Exception:raise SystemExit("PROTECTED_REPAIR_STOPPED (original cache untouched)")
