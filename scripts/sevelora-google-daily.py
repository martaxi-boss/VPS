#!/usr/bin/env python3
"""VPS-local refresh. Never write the authoritative catalogue or approve text."""
import hashlib
import importlib.util
import os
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

def review_queue(catalog,cache,approved):
    # Keep a queue of pending pairs only. Revalidate each approval against
    # the current source, not a possibly older list of pending IDs.
    rows=[];counts={l:{"approved":0,"missing":0,"structural_review":0,"structurally_clean":0} for l in m.pilot.LANGS}
    blocked={tuple(x) for x in approved.get("reviewRequired",[])}
    for p in catalog["products"]:
        q=m.editorial_source(p,approved.get("editorialReview",{})) if isinstance(approved,dict) else p
        for lang in m.pilot.LANGS:
            row={"id":p["id"],"language":lang,"sourceHash":m.guard.source_hash(p)}
            existing=approved.get("entries",{}).get(p["id"],{})
            try:
                current_hash=m.core.source_hash(m.PROFILE,m.project(q))
            except ValueError:
                current_hash=None
            if ((p["id"],lang) not in blocked and current_hash is not None
                    and existing.get("rawSourceHash")==row["sourceHash"]
                    and existing.get("sourceHash")==current_hash
                    and m.accepted(q,existing.get("translations",{}).get(lang),lang)):
                counts[lang]["approved"]+=1
                continue
            pair=m.candidate(p,cache,lang)
            if pair is None:
                counts[lang]["missing"]+=1
                row["status"]="missing_candidate";rows.append(row);continue
            corrected={};changes={}
            for f in m.pilot.FIELDS:
                corrected[f],edits=proposals.format_only(p,f,lang,pair[f])
                if edits:changes[f]=edits
            ok=m.accepted(q,corrected,lang)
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
    with m.pilot.exclusive_cache(private/"refresh"):
        activation=m.read(private/"activation.json")
        approved_activation={"schema":1,"engine":m.ENGINE,"enabled":True}
        private_activation={**approved_activation,"mode":"candidate_only"}
        if activation not in (approved_activation,private_activation):raise ValueError("not_approved_for_activation")
        candidate_only=activation==private_activation
        # The private mode has no access to, or authority over, an approved overlay.
        if not candidate_only:
            previous=m.read(output)
            if not validated_previous(previous):raise ValueError("initial_approval_missing")
            manifest=m.read(review,True)
            stamp=int((now or datetime.now(timezone.utc)).timestamp())
            m.returns.expire(m,private,manifest,stamp)
        c,sha=fresh_catalog(source,now)
        failed=False
        with m.pilot.exclusive_cache(cache):
            # Reconcile the working cache on every successful source refresh,
            # even if no translation is needed (including removals alone).
            # Original root-owned evidence remains separate from this cache.
            old=m.read(cache)
            if (old.get("mode")!=m.pilot.MODE or old.get("schema")!=1 or old.get("production_authorized") is not False
                    or not isinstance(old.get("entries"),dict) or not old["entries"]):
                raise ValueError("candidate_bootstrap_missing")
            if not candidate_only:
                def stable():
                    if (sha!=hashlib.sha256(source.read_bytes()).hexdigest()
                            or manifest!=m.read(review,True) or previous!=m.read(output)
                            or activation!=m.read(private/"activation.json")):
                        raise ValueError("generation_changed_restart")
                old=m.returns.checkpoint(m,private,c,old,previous,manifest,stamp,stable)
            planned,pending,_=m.pilot.make_plan(c,old)
            planned["sourceCatalogSha256"]=sha
            if sha!=hashlib.sha256(source.read_bytes()).hexdigest():
                raise ValueError("source_changed_restart")
            m.pilot.save(cache,planned)
            if pending:
                # Credentials are read only for actual translation requests.
                try:
                    os.environ["SEVELORA_GOOGLE_URL"]=(credentials/"google-url").read_text().strip()
                    os.environ["SEVELORA_SECRET"]=(credentials/"google-secret").read_text().strip()
                    args=SimpleNamespace(catalogue=source,cache=cache,translate=True,max_calls=120)
                    (invoke or m.pilot.run)(args)
                except Exception:
                    failed=True
                finally:
                    os.environ.pop("SEVELORA_GOOGLE_URL",None);os.environ.pop("SEVELORA_SECRET",None)
        # Publication validates each pair and prunes removed/stale products
        # even after a provider failure. No machine candidate is approved.
        if not candidate_only:stable()
        c,sha=fresh_catalog(source,now)
        if candidate_only:
            staged=review_queue(c,m.read(cache),{"entries":{},"reviewRequired":[]})
            report={"mode":"candidate_only","products":len(c["products"]),
                    "approved_pairs":0,"pending_pairs":len(c["products"])*len(m.pilot.LANGS),
                    "missing_pairs":sum(x["missing"] for x in staged["counts"].values()),
                    "structurally_clean_pairs":sum(x["structurally_clean"] for x in staged["counts"].values()),
                    "production_authorized":False}
        else:
            report=m.publish(source,cache,review,output,False)
            c,sha=fresh_catalog(source,now)
            staged=review_queue(c,m.read(cache),{**m.read(output),"editorialReview":m.read(review,True)})
        staged["sourceCatalogSha256"]=sha
        if sha!=hashlib.sha256(source.read_bytes()).hexdigest():
            raise ValueError("source_changed_restart")
        m.pilot.save(queue,staged)
        if candidate_only:
            print("GOOGLE_PRIVATE_DAILY_CANDIDATES="+m.pilot.json.dumps(report,sort_keys=True),flush=True)
        print("GOOGLE_DAILY_REVIEW_PENDING="+str(report["pending_pairs"]),flush=True)
        if failed:raise RuntimeError("translation_interrupted_checkpoint_retained")
        return report

def main():
    refresh(Path("/srv/projects/Sexshop"),Path(os.environ["CREDENTIALS_DIRECTORY"]))
if __name__=="__main__":
    try:main()
    except Exception:raise SystemExit("GOOGLE_LOCALIZATION_REFRESH_STOPPED (PT unaffected)")
