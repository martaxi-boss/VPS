#!/usr/bin/env python3
"""Read only the approved Google production state; never call Google or publish."""
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

def sha(path):
    if path.resolve()!=path or not path.is_file() or path.is_symlink() or path.stat().st_size>32*1024*1024:
        raise ValueError("unsafe_audit_input")
    return hashlib.sha256(path.read_bytes()).hexdigest()

def inspect(root,daily,now=None):
    root=root.resolve()
    working=root/".private/google-localization"
    source=root/"data/vivelavita-catalog.json"
    output=root/"data/localization/vivelavita-catalog.json.translations.json"
    files=[source,output,*(working/n for n in ("activation.json","candidates.json","review.json","review-queue.json"))]
    before={p:sha(p) for p in files}
    m=daily.m
    activation=m.read(working/"activation.json")
    if activation!={"schema":1,"engine":m.ENGINE,"enabled":True}:
        raise ValueError("production_activation_not_verified")
    catalog,source_sha=daily.fresh_catalog(source,now)
    cache=m.read(working/"candidates.json")
    review=m.read(working/"review.json")
    overlay=m.read(output)
    if not daily.validated_previous(overlay):
        raise ValueError("initial_approval_not_verified")
    expected,report=m.build(catalog,cache,review,overlay,require_complete=False)
    if expected!=overlay:
        raise ValueError("published_overlay_does_not_match_current_source_and_review")
    queue=m.read(working/"review-queue.json")
    expected_queue=daily.review_queue(catalog,cache,{**overlay,"editorialReview":review})
    expected_queue["sourceCatalogSha256"]=source_sha
    if queue!=expected_queue or len(queue["records"])!=report["pending_pairs"]:
        raise ValueError("review_queue_does_not_match_current_source")
    if report["approved_pairs"]+report["pending_pairs"]!=len(catalog["products"])*len(m.pilot.LANGS):
        raise ValueError("pair_inventory_mismatch")
    if before!={p:sha(p) for p in files} or before[source]!=source_sha:
        raise ValueError("state_changed_during_audit")
    return {"products":report["products"],"approved_pairs":report["approved_pairs"],"pending_pairs":report["pending_pairs"],
            "per_language":queue["counts"],"source_sha256":source_sha,"overlay_sha256":before[output],
            "catalogue_updated_at":catalog.get("updatedAt"),"provider_calls":0,"writes":0,
            "status":"review_required" if report["pending_pairs"] else "complete"}

def main():
    root=Path("/srv/projects/Sexshop")
    if root.resolve()!=root:raise ValueError("unsafe_root")
    runtime=root/".private/google-localization-runtime"
    # EXPECTED_RUNTIME is prepended by the read-only Actions job using Git blob hashes.
    expected=globals().get("EXPECTED_RUNTIME")
    if not isinstance(expected,dict) or len(expected)!=8:raise ValueError("runtime_manifest_missing")
    for name,want in expected.items():
        p=runtime/name
        if p.resolve()!=p or not p.is_file() or p.stat().st_uid!=0 or p.stat().st_mode&0o022:
            raise ValueError("unsafe_runtime")
        data=p.read_bytes()
        if hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()!=want:
            raise ValueError("runtime_drift")
    sys.dont_write_bytecode=True
    sys.path.insert(0,str(runtime))
    spec=importlib.util.spec_from_file_location("sevelora_live_daily",runtime/"sevelora-google-daily.py")
    daily=importlib.util.module_from_spec(spec);spec.loader.exec_module(daily)
    for name in ("sevelora-google-url","sevelora-google-secret","vivelavita-feed-url"):
        p=root/".private"/name
        if p.is_symlink() or not p.is_file() or p.stat().st_mode&0o077:
            raise ValueError("credential_file_missing_or_unsafe")
    for unit in ("sexshop.service","sexshop-vivelavita-sync.timer","sexshop-google-localization-retry.timer","nginx"):
        subprocess.run(["systemctl","is-active","--quiet",unit],check=True)
    source=subprocess.check_output(["runuser","-u","ubuntu","--","env","GIT_TERMINAL_PROMPT=0","git","ls-remote","--exit-code","https://github.com/martaxi-boss/Sexshop.git","refs/heads/main"],text=True,timeout=30).split()[0]
    active=os.readlink(root/"current")
    rollback=(root/"infra/previous-release.txt").read_text().strip()
    if active!="releases/"+source+"/app" or active==rollback or not (root/rollback).is_dir():
        raise ValueError("active_release_alignment_failed")
    result=inspect(root,daily)
    print("GOOGLE_PRODUCTION_AUDIT="+json.dumps(result,sort_keys=True),flush=True)
    print("GOOGLE_RUNTIME_ALIGNMENT=PASS files="+str(len(expected)),flush=True)
    print("GOOGLE_PRODUCTION_INTEGRITY=PASS",flush=True)
    if result["pending_pairs"]:
        print("GOOGLE_PRODUCTION_REVIEW_REQUIRED="+str(result["pending_pairs"]),flush=True)
if __name__=="__main__":
    try:main()
    except Exception as exc:
        # Never output private source text or credential material.
        print("GOOGLE_PRODUCTION_AUDIT_REFUSED="+type(exc).__name__,flush=True)
        raise SystemExit(1)
