#!/usr/bin/env python3
"""Stage existing private R7/R9 evidence without approving or publishing text."""
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("consolidate",HERE/"sevelora-google-consolidate.py")
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
m=module.m
root=Path("/srv/projects/Sexshop")
candidates=root/".private/google-candidates.json"
source=root/"data/vivelavita-catalog.json"
dirs=[p for p in Path("/home/ubuntu").glob(".sevelora-r9-*") if p.is_dir() and not p.is_symlink()]
if len(dirs)!=1:raise SystemExit("R9_STAGE_REFUSED: private evidence directory")
r7=dirs[0]/"r7/sevelora_google_revisao_r7.json"
r9=dirs[0]/"r9/sevelora_google_correcao_origem_r9_previa.json"
for path in (source,candidates,r7,r9):
    if path.is_symlink() or not path.is_file() or path.stat().st_size>32*1024*1024:
        raise SystemExit("R9_STAGE_REFUSED: unsafe input")
catalog,source_sha=m.pilot.load_catalog(source)
cache=m.read(candidates);editorial=m.read(r7);preview=m.read(r9)
before={str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in (source,candidates,r7,r9)}
draft=module.stage_editorial_review(catalog,cache,editorial,preview)
changed=copy.deepcopy(catalog)
changed["updatedAt"]="2099-01-01T00:00:00Z"
changed["products"][0]["price"]={"synthetic_price_change":True}
reused=module.stage_editorial_review(changed,cache,editorial,preview)
if reused["sourceCorrections"]!=draft["sourceCorrections"] or reused["proposedApprovals"]!=draft["proposedApprovals"]:
    raise SystemExit("R9_STAGE_REFUSED: metadata changed editorial review")
invalid=copy.deepcopy(catalog)
invalid["products"][0]["name"]+=" altered source"
try:
    module.stage_editorial_review(invalid,cache,editorial,preview)
except ValueError:
    pass
else:
    raise SystemExit("R9_STAGE_REFUSED: changed source accepted")
if len(catalog["products"])!=300 or len(draft["proposedApprovals"])!=1200:
    raise SystemExit("R9_STAGE_REFUSED: incomplete evidence")
after={str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in (source,candidates,r7,r9)}
if before!=after:raise SystemExit("R9_STAGE_REFUSED: input changed")
output=HERE.parent/"review-draft.json"
if output.exists():
    if m.read(output)!=draft:raise SystemExit("R9_STAGE_REFUSED: existing draft differs")
else:
    with m.pilot.exclusive_cache(output):
        m.pilot.save(output,draft)
if os.stat(output).st_mode & 0o077:raise SystemExit("R9_STAGE_REFUSED: unsafe draft permissions")
print("R9_PRIVATE_STAGE="+json.dumps({"source_sha256":source_sha,"products":len(catalog["products"]),
 "proposed_pairs":len(draft["proposedApprovals"]),"corrected_products":len(draft["sourceCorrections"]),
 "structurally_clean":sum(bool(x["structuralPass"]) for x in draft["proposedApprovals"]),
 "factual_pending":sum(bool(x["factualConfirmationPending"]) for x in draft["proposedApprovals"]),
 "semantic_approvals":0,"production_authorized":False,"price_date_reuse_verified":True,"changed_text_rejected":True},sort_keys=True),flush=True)
