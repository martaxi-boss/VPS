#!/usr/bin/env python3
"""VPS-local candidate refresh; approved texts only, no HTTP-path inference."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
from types import SimpleNamespace
HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("promote",HERE/"sevelora-google-promote.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
def main():
    root=Path("/srv/projects/Sexshop")
    private=root/".private/google-localization"
    source=root/"data/vivelavita-catalog.json"
    output=source.with_name(source.name+".translations.json")
    cache=private/"candidates.json"
    review=private/"review.json"
    activation=m.read(private/"activation.json")
    if activation!={"schema":1,"engine":m.ENGINE,"enabled":True}:raise ValueError("not_approved_for_activation")
    previous=m.read(output)
    if previous.get("initial_full_approval") is not True or previous.get("production_authorized") is not True or previous.get("engine")!=m.ENGINE:raise ValueError("initial_approval_missing")
    creds=Path(os.environ["CREDENTIALS_DIRECTORY"])
    os.environ["SEVELORA_GOOGLE_URL"]=(creds/"google-url").read_text().strip()
    os.environ["SEVELORA_SECRET"]=(creds/"google-secret").read_text().strip()
    args=SimpleNamespace(catalogue=source,cache=cache,translate=True,max_calls=120)
    # The source reader checks per-product hashes even if this process fails.
    # Completed provider batches are saved directly on the VPS, no runner boundary.
    with m.pilot.exclusive_cache(cache):
        m.pilot.run(args)
    m.publish(source,cache,review,output,False)
if __name__=="__main__":
    try:main()
    except Exception:raise SystemExit("GOOGLE_LOCALIZATION_REFRESH_STOPPED (PT unaffected)")
