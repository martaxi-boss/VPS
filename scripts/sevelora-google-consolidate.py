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

# Deliberately narrow: remove a locale's thousands separator only from a
# standalone integer followed by the same explicit technical unit as an
# ungrouped Portuguese integer. No decimals, units, signs, codes or digits
# are replaced, inferred, reordered or inserted.
UNITS=r"(?:mAh|kHz|MHz|Hz|rpm|dB|mm|cm|mL|ml|kg|g|W|V)"
SOURCE_INTEGER=re.compile(r"(?<![\w.,+\-\u2212])([1-9][0-9]{3,8})([ \u00a0\u202f]+)("+UNITS+r")(?!\w)")
GROUP_SEPARATOR={"en":r",","de":r"\.","es":r"\.","fr":r"[ \u00a0\u202f]"}

def normalize_grouped_integer(source,target,lang):
    if lang not in GROUP_SEPARATOR:return target
    source_values=collections.Counter((m.group(1),m.group(3)) for m in SOURCE_INTEGER.finditer(source))
    if not source_values:return target
    sep=GROUP_SEPARATOR[lang]
    grouped=re.compile(r"(?<![\w.,+\-\u2212])([1-9][0-9]{0,2}(?:"+sep+r"[0-9]{3}){1,2})([ \u00a0\u202f]+)("+UNITS+r")(?!\w)")
    matches=list(grouped.finditer(target))
    target_values=collections.Counter((m.group(1),m.group(3)) for m in SOURCE_INTEGER.finditer(target))
    matched_values=collections.Counter()
    replacements=[]
    for match in matches:
        digits=re.sub(sep,"",match.group(1))
        key=(digits,match.group(3))
        if key not in source_values:continue
        matched_values[key]+=1
        replacements.append((match.start(1),match.end(1),digits))
    if not replacements:return target
    # Match the exact count of unit-qualified occurrences, including the
    # already ungrouped values. Never guess which of repeated values to edit.
    if any(target_values[key]+n!=source_values[key] for key,n in matched_values.items()):return target
    result=target
    for start,end,value in reversed(replacements):
        result=result[:start]+value+result[end:]
    if re.sub(r"[^0-9]","",result)!=re.sub(r"[^0-9]","",target):return target
    # The existing stricter source and Core contracts must both agree;
    # all other numeric tokens must already match in the same order.
    if m.guard.number_sequence(source)!=m.guard.number_sequence(result):return target
    if m.core._numbers(source)!=m.core._numbers(result):return target
    if m.guard.reference_sequence(target)!=m.guard.reference_sequence(result):return target
    return result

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

def consolidate(catalog,cache,repair):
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
                grouped=normalize_grouped_integer(p[f],text,lang)
                if grouped!=text:options[f].append((2,grouped,"unambiguous_integer_format"))
                alt=alternatives.get((pid,lang,f))
                if (alt and alt.get("after_structural") is True
                        and alt.get("sourceHash")==m.pilot.digest([p["brand"],p[f]])
                        and alt.get("originalTargetHash")==m.pilot.digest(value)
                        and isinstance(alt.get("candidate"),str)):
                    v=alt["candidate"]
                    v,_=formatting.format_only(p,f,lang,v)
                    if all(o[1]!=v for o in options[f]):options[f].append((3,v,"protected_retry"))
                    grouped=normalize_grouped_integer(p[f],v,lang)
                    if all(o[1]!=grouped for o in options[f]):options[f].append((4,grouped,"protected_retry_integer_format"))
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
                if not format_pass:
                    c["recovered_by_existing_alternative"]+=1
                    if any("integer_format" in method for method in methods.values()):
                        c["recovered_by_unambiguous_integer_format"]+=1
                row.update({"status":"structural_pass_semantic_pending","proposedText":pair,
                            "proposedTargetHash":m.pair_hash(pair),"methods":methods})
            else:
                c["structural_review"]+=1
                reasons=failure_reasons(p,normalized,lang)
                for reason in reasons:c["reason_"+reason]+=1
                row.update({"status":"structural_review","reasons":reasons,
                            "formatProposedText":normalized})
            records.append(row)
    result={"schema":1,"mode":"google-consolidated-review-v2","engine":m.ENGINE,
            "production_authorized":False,"semantic_review":"not_performed",
            "records":records,"summary":{l:dict(c) for l,c in counts.items()}}
    return result

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("source",type=Path);ap.add_argument("cache",type=Path)
    ap.add_argument("repair",type=Path);ap.add_argument("private_dir",type=Path)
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
    output=a.private_dir/("google-consolidated-review-v2-"+sha[:16]+"-"+cache_sha[:16]+"-"+repair_sha[:16]+".json")
    with m.pilot.exclusive_cache(output):
        report=consolidate(c,cache,repair)
        report.update({"sourceCatalogSha256":sha,"originalCacheSha256":cache_sha,"repairSha256":repair_sha})
        if (sha!=hashlib.sha256(a.source.read_bytes()).hexdigest() or a.cache.read_bytes()!=cache_raw
                or a.repair.read_bytes()!=repair_raw):raise ValueError("source_changed_restart")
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
