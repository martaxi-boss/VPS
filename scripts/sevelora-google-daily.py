#!/usr/bin/env python3
"""VPS-local refresh. Never write the authoritative catalogue or approve text."""
import hashlib
import importlib.util
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
HERE=Path(__file__).resolve().parent
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,HERE/path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module
m=load("promote","sevelora-google-promote.py")
proposals=load("review_proposals","sevelora-google-review-proposals.py")

def fresh_catalog(source,now=None):
    catalog,sha=m.pilot.load_catalog(source)
    raw=catalog.get("updatedAt")
    if not isinstance(raw,str):raise ValueError("catalogue_freshness_missing")
    updated=datetime.fromisoformat(raw.replace("Z","+00:00"))
    if updated.tzinfo is None:raise ValueError("catalogue_timestamp_without_zone")
    age=((now or datetime.now(timezone.utc))-updated).total_seconds()
    if not -300<=age<=36*3600 or not 200<=len(catalog["products"])<=300:
        raise ValueError("source_not_authoritative")
    return catalog,sha

def validated_previous(previous):
    return (isinstance(previous,dict) and previous.get("schema")==1
            and previous.get("site")==m.SITE and previous.get("engine")==m.ENGINE
            and previous.get("profileHash")==m.core.profile_hash(m.PROFILE)
            and previous.get("mode")==m.MODE and previous.get("production_authorized") is True
            and previous.get("initial_full_approval") is True
            and isinstance(previous.get("entries"),dict)
            and m.core._review_keys(m.PROFILE,previous) is not None)

def review_queue(catalog,cache):
    # Existing format-only proposals are never implicit semantic decisions.
    rows=[];counts={l:{"missing":0,"structural_review":0,"structurally_clean":0} for l in m.pilot.LANGS}
    for p in catalog["products"]:
        for lang in m.pilot.LANGS:
            pair=m.candidate(p,cache,lang)
            row={"id":p["id"],"language":lang,"sourceHash":m.guard.source_hash(p)}
            if pair is None:
                counts[lang]["missing"]+=1
                row["status"]="missing_candidate";rows.append(row);continue
            corrected={};changes={}
            for f in m.pilot.FIELDS:
                corrected[f],edits=proposals.format_only(p,f,lang,pair[f])
                if edits:changes[f]=edits
            ok=m.accepted(p,corrected,lang)
            status="structurally_clean" if ok else "structural_review"
            counts[lang][status]+=1
            row.update({"status":status,"candidateHash":m.pair_hash(pair),"proposedTargetHash":m.pair_hash(corrected),
                        "formatChanges":changes})
            if changes:row["proposedText"]=corrected
            rows.append(row)
    return {"schema":1,"engine":m.ENGINE,"production_authorized":False,
            "semantic_review":"not_performed","counts":counts,"records":rows}

def refresh(root,credentials,*,invoke=None,now=None):
    root=root.resolve()
    private=root/".private/google-localization"
    source=root/"data/vivelavita-catalog.json"
    output=root/"data/localization/vivelavita-catalog.json.translations.json"
    cache=private/"candidates.json"
    review=private/"review.json"
    queue=private/"review-queue.json"
    activation=m.read(private/"activation.json")
    if activation!={"schema":1,"engine":m.ENGINE,"enabled":True}:raise ValueError("not_approved_for_activation")
    previous=m.read(output)
    if not validated_previous(previous):raise ValueError("initial_approval_missing")
    # Refuse to start from an empty or missing cache: the initial certified
    # candidates must be copied from private evidence during installation.
    old=m.read(cache)
    if (old.get("mode")!=m.pilot.MODE or old.get("schema")!=1 or old.get("production_authorized") is not False
            or not isinstance(old.get("entries"),dict) or not old["entries"]):
        raise ValueError("candidate_bootstrap_missing")
    with m.pilot.exclusive_cache(private/"refresh"):
        c,sha=fresh_catalog(source,now)
        _,pending,_=m.pilot.make_plan(c,old)
        failed=False
        if pending:
            # LoadCredential supplies private files. No credentials in
            # arguments, shell output or the approved sidecar.
            os.environ["SEVELORA_GOOGLE_URL"]=(credentials/"google-url").read_text().strip()
            os.environ["SEVELORA_SECRET"]=(credentials/"google-secret").read_text().strip()
            try:
                args=SimpleNamespace(catalogue=source,cache=cache,translate=True,max_calls=120)
                with m.pilot.exclusive_cache(cache):
                    (invoke or m.pilot.run)(args)
            except Exception:
                failed=True
            finally:
                os.environ.pop("SEVELORA_GOOGLE_URL",None);os.environ.pop("SEVELORA_SECRET",None)
        # Re-read the current source, not a stale snapshot. A price-only
        # refresh is safe because publication validates every source hash.
        c,sha=fresh_catalog(source,now)
        current=m.read(cache)
        staged=review_queue(c,current)
        staged["sourceCatalogSha256"]=sha
        m.pilot.save(queue,staged)
        report=m.publish(source,cache,review,output,False)
        print("GOOGLE_DAILY_REVIEW_PENDING="+str(report["pending_pairs"]),flush=True)
        if failed:raise RuntimeError("translation_interrupted_checkpoint_retained")
        return report

def main():
    refresh(Path("/srv/projects/Sexshop"),Path(os.environ["CREDENTIALS_DIRECTORY"]))
if __name__=="__main__":
    try:main()
    except Exception:raise SystemExit("GOOGLE_LOCALIZATION_REFRESH_STOPPED (PT unaffected)")
