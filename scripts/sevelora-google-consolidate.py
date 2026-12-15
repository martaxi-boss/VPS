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

def validate_source_preview(catalog,cache,editorial,preview):
    """Recalculate a separate, unapproved review preview; never adopt source changes."""
    if editorial is None:
        raise ValueError("editorial_draft_required")
    editorial_index(catalog,cache,editorial)
    if (not isinstance(preview,dict) or type(preview.get("schema")) is not int
            or preview["schema"]!=1 or preview.get("mode")!="private-source-correction-preview-v1"
            or preview.get("production_authorized") is not False
            or type(preview.get("semantic_approvals")) is not int or preview["semantic_approvals"]!=0
            or "approvals" in preview
            or preview.get("originalCacheSha256")!=editorial["originalCacheSha256"]
            or not isinstance(preview.get("sourceWorkbookSha256"),str)
            or not re.fullmatch(r"[0-9a-f]{64}",preview["sourceWorkbookSha256"])
            or preview["sourceWorkbookSha256"]!=editorial.get("sourceWorkbookSha256")
            or not isinstance(preview.get("source_records"),list)
            or not isinstance(preview.get("records"),list)
            or not isinstance(preview.get("factual_publication_blockers"),list)):
        raise ValueError("invalid_source_preview")
    products={p["id"]:p for p in catalog["products"]}
    if len(products)!=len(catalog["products"]):
        raise ValueError("duplicate_source")
    expected={(i,l) for i in products for l in m.pilot.LANGS}
    original={(r["id"],r["language"]):r for r in editorial["records"]}
    if len(preview["source_records"])>len(products) or len(preview["records"])>len(expected):
        raise ValueError("preview_size")
    sources={}
    for row in preview["source_records"]:
        if not isinstance(row,dict) or not isinstance(row.get("id"),str):
            raise ValueError("invalid_preview_source")
        pid=row["id"]
        if pid not in products or pid in sources:
            raise ValueError("unexpected_preview_source")
        p=products[pid];q=row.get("proposedSource")
        if (not isinstance(q,dict) or set(q)!={"id","name","description","brand"}
                or q["id"]!=pid or q["brand"]!=p["brand"]
                or not all(isinstance(q[f],str) and q[f].strip()
                           and m.pilot.units(q[f])<=(500 if f=="name" else 12000)
                           for f in m.pilot.FIELDS)
                or row.get("rawSourceHash")!=m.guard.source_hash(p)
                or row.get("proposedSourceHash")!=m.guard.source_hash(q)
                or row["rawSourceHash"]==row["proposedSourceHash"]):
            raise ValueError("stale_or_invalid_preview_source")
        m.core.source_hash(m.PROFILE,m.project(q))
        sources[pid]=dict(q)
    replacements={}
    for row in preview["records"]:
        if (not isinstance(row,dict) or not isinstance(row.get("id"),str)
                or row.get("language") not in m.pilot.LANGS or row.get("decision")!="review_pending"):
            raise ValueError("invalid_preview_pair")
        key=(row["id"],row["language"])
        if key not in expected or key in replacements:
            raise ValueError("unexpected_preview_pair")
        p=products[key[0]];q=sources.get(key[0],p);base=original[key]
        target=row.get("proposedText")
        if (row.get("rawSourceHash")!=base["sourceHash"]
                or row.get("rawCandidateHash")!=base["candidateHash"]
                or row.get("proposedSourceHash")!=m.guard.source_hash(q)
                or not isinstance(target,dict) or set(target)!=set(m.pilot.FIELDS)
                or not all(isinstance(target[f],str) and target[f].strip()
                           and m.pilot.units(target[f])<=(500 if f=="name" else 12000)
                           and not re.search(r"[\x00-\x1f\x7f<>]",target[f]) for f in m.pilot.FIELDS)
                or row.get("proposedTargetHash")!=m.pair_hash(target)):
            raise ValueError("stale_or_invalid_preview_pair")
        replacements[key]=dict(target)
    if not {(i,l) for i in sources for l in m.pilot.LANGS}<=set(replacements):
        raise ValueError("missing_corrected_source_language")
    unresolved=set()
    for row in preview["factual_publication_blockers"]:
        if (not isinstance(row,dict) or not isinstance(row.get("id"),str)
                or row["id"] not in products or row["id"] in unresolved
                or row.get("status") not in ("supplier_confirmation_required","withheld_pending_supplier_confirmation")):
            raise ValueError("invalid_factual_blocker")
        unresolved.add(row["id"])
    results=[];counts={l:collections.Counter() for l in m.pilot.LANGS}
    for key in sorted(expected):
        pid,lang=key;p=products[pid];q=sources.get(pid,p);base=original[key]
        target=replacements.get(key,base["proposedText"])
        raw_ok=not failure_reasons(p,base["proposedText"],lang)
        reasons=failure_reasons(q,target,lang);ok=not reasons
        counts[lang]["raw_pass" if raw_ok else "raw_pending"]+=1
        counts[lang]["preview_pass" if ok else "preview_pending"]+=1
        results.append({"id":pid,"language":lang,"rawSourceHash":base["sourceHash"],
                        "previewSourceHash":m.guard.source_hash(q),"candidateHash":base["candidateHash"],
                        "previewTargetHash":m.pair_hash(target),"previewPass":ok,"reasons":reasons,
                        "factual_confirmation_pending":pid in unresolved,"decision":"review_pending"})
    return {"schema":1,"mode":"private-source-preview-validation-v1","production_authorized":False,
            "semantic_approvals":0,"semantic_review":"not_performed","source_changes_adopted":False,
            "corrected_source_products":len(sources),"factual_confirmation_pending":sorted(unresolved),
            "records":results,"languages":{l:dict(c) for l,c in counts.items()}}

def stage_editorial_review(catalog,cache,editorial,preview):
    """Turn validated R9 evidence into a private, unapproved review draft."""
    validation=validate_source_preview(catalog,cache,editorial,preview)
    if len(validation["records"])!=len(catalog["products"])*len(m.pilot.LANGS):
        raise ValueError("incomplete_r9_preview")
    sources={r["id"]:r for r in preview["source_records"]}
    replacements={(r["id"],r["language"]):r for r in preview["records"]}
    base={(r["id"],r["language"]):r for r in editorial["records"]}
    products={p["id"]:p for p in catalog["products"]}
    corrections={pid:{"rawSourceHash":r["rawSourceHash"],
                      "proposedSourceHash":r["proposedSourceHash"],
                      "source":r["proposedSource"]} for pid,r in sources.items()}
    proposed=[]
    for result in validation["records"]:
        key=(result["id"],result["language"]);p=products[key[0]]
        source=sources.get(key[0],{}).get("proposedSource",p)
        target=replacements.get(key,base[key])["proposedText"]
        proposed.append({"id":key[0],"language":key[1],
                         "rawSourceHash":m.guard.source_hash(p),
                         "sourceHash":m.guard.source_hash(source),
                         "candidateHash":base[key]["candidateHash"],
                         "targetHash":m.pair_hash(target),"text":target,
                         "reviewedFields":[],"decision":"review_pending",
                         "structuralPass":result["previewPass"],
                         "factualConfirmationPending":result["factual_confirmation_pending"]})
    return {"schema":1,"engine":m.ENGINE,"production_authorized":False,
            "semantic_review":"not_performed","semantic_approvals":0,
            "sourceCorrections":corrections,"proposedApprovals":proposed,
            "sourceCatalogSha256":cache["sourceCatalogSha256"],
            "originalCacheSha256":hashlib.sha256(m.pilot.encode(cache)).hexdigest()}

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
    ap.add_argument("--source-preview",type=Path,help="Validate a separate unapproved source correction preview")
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
    preview=None;preview_raw=None;preview_sha=None
    if a.source_preview is not None:
        pp=a.source_preview
        if editorial is None or (pp.is_symlink() or not pp.is_file() or pp.resolve()!=pp.absolute()
                or pp.stat().st_size>32*1024*1024 or pp.stat().st_mode & 0o077
                or pp.resolve() in (a.source.resolve(),a.cache.resolve(),a.repair.resolve(),a.editorial_proposals.resolve())):
            raise ValueError("unsafe_source_preview_input")
        preview_raw=pp.read_bytes();preview_sha=hashlib.sha256(preview_raw).hexdigest()
        preview=json.loads(preview_raw)
        if not isinstance(preview,dict) or preview.get("originalCacheSha256")!=cache_sha:
            raise ValueError("preview_cache_mismatch")
    suffix=("-"+editorial_sha[:16]) if editorial_sha else ""
    if preview_sha:suffix+="-"+preview_sha[:16]
    output=a.private_dir/("google-consolidated-review-"+sha[:16]+"-"+cache_sha[:16]+"-"+repair_sha[:16]+suffix+".json")
    with m.pilot.exclusive_cache(output):
        report=consolidate(c,cache,repair,editorial)
        if editorial_sha:report["editorialSha256"]=editorial_sha
        if preview_sha:
            report["sourcePreviewSha256"]=preview_sha
            report["sourcePreviewValidation"]=validate_source_preview(c,cache,editorial,preview)
        report.update({"sourceCatalogSha256":sha,"originalCacheSha256":cache_sha,"repairSha256":repair_sha})
        if (sha!=hashlib.sha256(a.source.read_bytes()).hexdigest() or a.cache.read_bytes()!=cache_raw
                or a.repair.read_bytes()!=repair_raw
                or (a.editorial_proposals is not None and a.editorial_proposals.read_bytes()!=editorial_raw)
                or (a.source_preview is not None and a.source_preview.read_bytes()!=preview_raw)):
            raise ValueError("source_changed_restart")
        if output.exists():
            if m.read(output)!=report:raise ValueError("existing_evidence_mismatch")
        else:m.pilot.save(output,report)
        if preview is not None:
            draft=stage_editorial_review(c,cache,editorial,preview)
            draft_path=a.private_dir/("google-r9-editorial-draft-"+sha[:16]+"-"+preview_sha[:16]+".json")
            with m.pilot.exclusive_cache(draft_path):
                if draft_path.exists():
                    if m.read(draft_path)!=draft:raise ValueError("existing_review_draft_mismatch")
                else:m.pilot.save(draft_path,draft)
    print("GOOGLE_CONSOLIDATED_REVIEW="+json.dumps({"products":len(c["products"]),
        "pairs":len(report["records"]),"languages":report["summary"],"semantic_approvals":0,
        "source_snapshot_matches":cache.get("sourceCatalogSha256")==sha,
        "production_authorized":False},sort_keys=True),flush=True)
if __name__=="__main__":
    try:main()
    except Exception:raise SystemExit("CONSOLIDATION_STOPPED (original data unchanged)")
