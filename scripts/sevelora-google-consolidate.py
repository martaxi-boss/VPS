#!/usr/bin/env python3
"""Consolidate existing private candidates, without requests or semantic approval."""
import argparse
import collections
import hashlib
import importlib.util
import itertools
import json
import re
from pathlib import Path
HERE=Path(__file__).resolve().parent
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,HERE/path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module
m=load("promote","sevelora-google-promote.py")
formatting=load("formatting","sevelora-google-review-proposals.py")

def failure_reasons(product,pair,lang):
    reasons=set()
    for f in m.pilot.FIELDS:
        s=product[f];t=pair[f];b=product["brand"]
        if not isinstance(t,str) or not t.strip() or m.pilot.units(t)>(500 if f=="name" else 12000) or re.search(r"[\x00-\x1f\x7f<>]",t):
            reasons.add("text_integrity")
        if m.guard.numbers(s)!=m.guard.numbers(t):reasons.add("numeric_values")
        if m.guard.reference_sequence(s)!=m.guard.reference_sequence(t):reasons.add("references")
        try:
            if m.guard.trademark_sequence(s,b)!=m.guard.trademark_sequence(t,b):reasons.add("trademark")
        except ValueError:reasons.add("ambiguous_brand")
        if not m.guard.brand_occurrences_preserved(s,t,b):reasons.add("brand_occurrences")
        if m.guard.preserve_brand_spelling(s,t,b)!=t:reasons.add("brand_spelling")
        if f=="description" and s.strip().casefold()==t.strip().casefold():reasons.add("unchanged_description")
    try:
        m.core.source_hash(m.PROFILE,m.project(product))
        if not m.core.valid_pair(m.PROFILE,m.project(product),pair):reasons.add("core_text_contract")
    except (ValueError,TypeError,KeyError):reasons.add("source_projection")
    if not reasons and not m.accepted(product,pair,lang):reasons.add("combined_guard")
    return sorted(reasons)

def editorial_index(catalog,cache,package):
    """Validate a private review draft. Never trust its pass labels or approve it."""
    if package is None:return {}
    if (not isinstance(package,dict) or type(package.get("schema")) is not int
            or package["schema"]!=1 or package.get("mode")!="google-editorial-review-draft-v1"
            or package.get("engine")!=m.ENGINE or package.get("production_authorized") is not False
            or package.get("semantic_review")!="partial_not_complete"
            or type(package.get("semantic_approvals")) is not int or package["semantic_approvals"]!=0
            or "approvals" in package
            or not isinstance(package.get("sourceCatalogSha256"),str)
            or not re.fullmatch(r"[0-9a-f]{64}",package["sourceCatalogSha256"])
            or package["sourceCatalogSha256"]!=cache.get("sourceCatalogSha256")
            or package.get("originalCacheSha256")!=hashlib.sha256(m.pilot.encode(cache)).hexdigest()
            or not isinstance(package.get("records"),list)):
        raise ValueError("invalid_editorial_package")
    expected={(p["id"],lang):p for p in catalog["products"] for lang in m.pilot.LANGS}
    if len(package["records"])!=len(expected):raise ValueError("incomplete_editorial_package")
    seen=set();alternatives={}
    for row in package["records"]:
        if (not isinstance(row,dict) or not isinstance(row.get("id"),str)
                or row.get("language") not in m.pilot.LANGS or row.get("decision")!="review_pending"):
            raise ValueError("invalid_editorial_record")
        key=(row["id"],row["language"])
        if key in seen or key not in expected:raise ValueError("unexpected_editorial_key")
        seen.add(key);p=expected[key]
        original=m.candidate(p,cache,key[1]);proposed=row.get("proposedText")
        if (original is None or row.get("sourceHash")!=m.guard.source_hash(p)
                or row.get("candidateHash")!=m.pair_hash(original)
                or not isinstance(proposed,dict) or set(proposed)!=set(m.pilot.FIELDS)
                or not all(isinstance(proposed[f],str) and proposed[f].strip()
                           and m.pilot.units(proposed[f])<=(500 if f=="name" else 12000)
                           for f in m.pilot.FIELDS)
                or row.get("proposedTargetHash")!=m.pair_hash(proposed)):
            raise ValueError("stale_or_invalid_editorial_record")
        changed=[f for f in m.pilot.FIELDS if original[f]!=proposed[f]]
        if changed:
            if any(re.search(r"[\x00-\x1f\x7f<>]",proposed[f]) for f in changed):
                raise ValueError("unsafe_editorial_text")
            ok=m.accepted(p,proposed,key[1])
            alternatives[key]={"text":dict(proposed),"targetHash":m.pair_hash(proposed),
                               "changedFields":changed,"combinedGuardPass":ok,
                               "reasons":[] if ok else failure_reasons(p,proposed,key[1])}
    if seen!=set(expected):raise ValueError("incomplete_editorial_package")
    return alternatives

def consolidate(catalog,cache,repair,editorial=None):
    if (cache.get("schema")!=1 or cache.get("mode")!=m.pilot.MODE
            or cache.get("sourceLanguage")!="pt-PT" or cache.get("production_authorized") is not False
            or not isinstance(cache.get("entries"),dict)):raise ValueError("invalid_candidate_cache")
    if (repair.get("schema")!=1 or repair.get("mode")!="google-protected-repair-pilot-v1"
            or repair.get("production_authorized") is not False or repair.get("semantic_review")!="not_performed"
            or not isinstance(repair.get("results"),list)):raise ValueError("invalid_repair_evidence")
    alternatives={}
    for row in repair["results"]:
        key=(row["id"],row["language"],row["field"])
        if key in alternatives:raise ValueError("duplicate_repair_record")
        alternatives[key]=row
    editorial_options=editorial_index(catalog,cache,editorial)
    records=[];counts={l:collections.Counter() for l in m.pilot.LANGS}
    for p in catalog["products"]:
        pid=p["id"]
        for lang in m.pilot.LANGS:
            c=counts[lang]
            source_hash=m.guard.source_hash(p)
            original=m.candidate(p,cache,lang)
            row={"id":pid,"language":lang,"sourceHash":source_hash,"decision":"review_pending"}
            if original is None:
                c["missing_or_stale_pairs"]+=1
                row["status"]="missing_or_stale";records.append(row);continue
            c["complete_pairs"]+=1
            row["candidateHash"]=m.pair_hash(original)
            options={};normalized={}
            for f in m.pilot.FIELDS:
                value=original[f];text,changes=formatting.format_only(p,f,lang,value)
                normalized[f]=text
                options[f]=[(0,value,"original")]
                if text!=value:options[f].append((1,text,"format_only"))
                alt=alternatives.get((pid,lang,f))
                if (alt and alt.get("after_structural") is True
                        and alt.get("sourceHash")==m.pilot.digest([p["brand"],p[f]])
                        and alt.get("originalTargetHash")==m.pilot.digest(value)
                        and isinstance(alt.get("candidate"),str)):
                    v=alt["candidate"]
                    v,_=formatting.format_only(p,f,lang,v)
                    if all(o[1]!=v for o in options[f]):options[f].append((2,v,"protected_retry"))
            if m.accepted(p,original,lang):c["original_structural_pass"]+=1
            format_pass=m.accepted(p,normalized,lang)
            if format_pass:c["format_structural_pass"]+=1
            # Keep the least changed passing alternative, never infer quality
            # from a structural pass. The reviewer can choose a different text.
            passing=[]
            for combo in itertools.product(*(options[f] for f in m.pilot.FIELDS)):
                pair={f:o[1] for f,o in zip(m.pilot.FIELDS,combo)}
                if m.accepted(p,pair,lang):
                    passing.append((sum(o[0] for o in combo),sum(o[0]>0 for o in combo),
                                    pair,{f:o[2] for f,o in zip(m.pilot.FIELDS,combo)}))
            if passing:
                _,_,pair,methods=min(passing,key=lambda x:(x[0],x[1]))
                c["consolidated_structural_pass"]+=1
                if not format_pass:c["recovered_by_existing_alternative"]+=1
                row.update({"status":"structural_pass_semantic_pending","proposedText":pair,
                            "proposedTargetHash":m.pair_hash(pair),"methods":methods})
            else:
                c["structural_review"]+=1
                reasons=failure_reasons(p,normalized,lang)
                for reason in reasons:c["reason_"+reason]+=1
                row.update({"status":"structural_review","reasons":reasons,
                            "formatProposedText":normalized})
            option=editorial_options.get((pid,lang))
            if option is not None:
                row["editorialAlternative"]=option
                c["editorial_changed_pairs"]+=1
                c["editorial_changed_fields"]+=len(option["changedFields"])
                if option["combinedGuardPass"]:
                    c["editorial_structural_pass"]+=1
                    if row["status"]=="structural_review":c["editorial_additional_review_option"]+=1
                # Preserve the consolidated choice and all approval gates.
                # A reviewer may choose this alternative; it is not an approval.
            records.append(row)
    result={"schema":1,"mode":"google-consolidated-review-v1","engine":m.ENGINE,
            "production_authorized":False,"semantic_review":"not_performed",
            "records":records,"summary":{l:dict(c) for l,c in counts.items()}}
    return result

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("source",type=Path);ap.add_argument("cache",type=Path)
    ap.add_argument("repair",type=Path);ap.add_argument("private_dir",type=Path)
    ap.add_argument("--editorial-proposals",type=Path,help="Optional private hash-bound review draft; no approval")
    a=ap.parse_args()
    # Read the current source, not a stale assumption. Protect the original
    # evidence by checking identities, source hashes and post-read digests.
    c,sha=m.pilot.load_catalog(a.source)
    for path in (a.cache,a.repair):
        if path.is_symlink() or not path.is_file() or path.stat().st_size>32*1024*1024 or path.stat().st_mode & 0o077:
            raise ValueError("unsafe_private_input")
    cache_raw=a.cache.read_bytes();repair_raw=a.repair.read_bytes()
    cache=json.loads(cache_raw);repair=json.loads(repair_raw)
    cache_sha=hashlib.sha256(cache_raw).hexdigest();repair_sha=hashlib.sha256(repair_raw).hexdigest()
    if not a.private_dir.is_dir() or a.private_dir.is_symlink() or a.private_dir.resolve()!=a.private_dir.absolute():
        raise ValueError("unsafe_private_directory")
    editorial=None;editorial_raw=None;editorial_sha=None
    if a.editorial_proposals is not None:
        ep=a.editorial_proposals
        if (ep.is_symlink() or not ep.is_file() or ep.resolve()!=ep.absolute()
                or ep.stat().st_size>32*1024*1024 or ep.stat().st_mode & 0o077
                or ep.resolve() in (a.source.resolve(),a.cache.resolve(),a.repair.resolve())):
            raise ValueError("unsafe_editorial_input")
        editorial_raw=ep.read_bytes();editorial_sha=hashlib.sha256(editorial_raw).hexdigest()
        editorial=json.loads(editorial_raw)
        if not isinstance(editorial,dict) or editorial.get("originalCacheSha256")!=cache_sha:
            raise ValueError("editorial_cache_mismatch")
    suffix=("-"+editorial_sha[:16]) if editorial_sha else ""
    output=a.private_dir/("google-consolidated-review-"+sha[:16]+"-"+cache_sha[:16]+"-"+repair_sha[:16]+suffix+".json")
    with m.pilot.exclusive_cache(output):
        report=consolidate(c,cache,repair,editorial)
        if editorial_sha:report["editorialSha256"]=editorial_sha
        report.update({"sourceCatalogSha256":sha,"originalCacheSha256":cache_sha,"repairSha256":repair_sha})
        if (sha!=hashlib.sha256(a.source.read_bytes()).hexdigest() or a.cache.read_bytes()!=cache_raw
                or a.repair.read_bytes()!=repair_raw
                or (a.editorial_proposals is not None and a.editorial_proposals.read_bytes()!=editorial_raw)):
            raise ValueError("source_changed_restart")
        if output.exists():
            if m.read(output)!=report:raise ValueError("existing_evidence_mismatch")
        else:m.pilot.save(output,report)
    print("GOOGLE_CONSOLIDATED_REVIEW="+json.dumps({"products":len(c["products"]),
        "pairs":len(report["records"]),"languages":report["summary"],"semantic_approvals":0,
        "source_snapshot_matches":cache.get("sourceCatalogSha256")==sha,
        "production_authorized":False},sort_keys=True),flush=True)
if __name__=="__main__":
    try:main()
    except Exception:raise SystemExit("CONSOLIDATION_STOPPED (original data unchanged)")
