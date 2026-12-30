"""Offline proposal: private, bounded cache of original approved candidates.

Not installed; no CLI, filesystem location, permissions or production action.
The current review manifest is the only decision authority for restoration.
The archive is never itself an approved overlay or a source of approval.
"""
import copy
import hashlib
import json
import re

MODE = "sevelora-returning-candidates-v1"
MAX_PAIRS = 1200
MAX_BYTES = 16 * 1024 * 1024
TTL_SECONDS = 90 * 86400
HASH = re.compile(r"[a-f0-9]{64}\Z")
PID = re.compile(r"[0-9]+(?:-[0-9]+)?\Z")


def fingerprint(decision):
    return hashlib.sha256(json.dumps(decision,ensure_ascii=False,sort_keys=True,
        separators=(",",":")).encode()).hexdigest()


def empty(m):
    return {"schema":1,"mode":MODE,"engine":m.ENGINE,"profileHash":m.core.profile_hash(m.PROFILE),
            "production_authorized":False,"entries":[]}


def fields(m, values):
    if not isinstance(values,dict) or set(values)!=set(m.pilot.FIELDS):
        raise ValueError("invalid_candidate_fields")
    result={}
    for f in m.pilot.FIELDS:
        item=values[f]
        if (not isinstance(item,dict) or not HASH.fullmatch(item.get("sourceHash",""))
                or not isinstance(item.get("text"),str) or not item["text"].strip()
                or len(item["text"])>15000):
            raise ValueError("invalid_candidate_field")
        result[f]={"sourceHash":item["sourceHash"],"text":item["text"],"status":"review_required"}
    return result


def target(m,lang,values,decision):
    raw={f:values[f]["text"] for f in m.pilot.FIELDS}
    if m.pair_hash(raw)!=decision.get("candidateHash"):
        raise ValueError("candidate_hash_mismatch")
    result=decision.get("text",{f:m.plain(raw[f],lang) for f in m.pilot.FIELDS})
    if m.pair_hash(result)!=decision.get("targetHash"):
        raise ValueError("target_hash_mismatch")
    return result


def raw_hash(decision):
    # For a correction, require the uncorrected hash explicitly; do not
    # infer that a changed supplier text is the approved original.
    return decision.get("rawSourceHash",decision.get("sourceHash"))


def current_pair(m,p,lang,values,decision):
    if not decision or p.get("inStock") is not True:
        return False
    try:
        # This helper only handles exact raw/candidate identity. The caller
        # checks the current editorial correction and accepted target too.
        return (raw_hash(decision)==m.guard.source_hash(p)
                and all(values[f]["sourceHash"]==m.pilot.digest([p["brand"],p[f]]) for f in m.pilot.FIELDS)
                and bool(target(m,lang,values,decision)))
    except (ValueError,TypeError,KeyError,AttributeError):
        return False


def prune(m,archive,decisions,now,ttl=TTL_SECONDS,max_pairs=MAX_PAIRS,max_bytes=MAX_BYTES):
    if (type(now) is not int or now<0 or type(ttl) is not int or not 1<=ttl<=TTL_SECONDS
            or type(max_pairs) is not int or not 1<=max_pairs<=MAX_PAIRS
            or type(max_bytes) is not int or not 512<=max_bytes<=MAX_BYTES):
        raise ValueError("archive_bounds")
    header=empty(m)
    if (not isinstance(archive,dict) or set(archive)!=set(header)
            or type(archive.get("schema")) is not int or archive.get("production_authorized") is not False
            or any(archive[k]!=header[k] for k in header if k!="entries")
            or not isinstance(archive["entries"],list) or len(archive["entries"])>MAX_PAIRS
            or len(m.pilot.encode(archive))>MAX_BYTES):
        raise ValueError("archive_header_or_size")
    rows={};seen=set()
    for r in archive["entries"]:
        if (not isinstance(r,dict) or set(r)!={"id","language","rawSourceHash","sourceHash","decisionDigest","savedAt","candidate"}
                or not isinstance(r["id"],str) or not PID.fullmatch(r["id"]) or r["language"] not in m.pilot.LANGS
                or any(not isinstance(r[k],str) or not HASH.fullmatch(r[k]) for k in ("rawSourceHash","sourceHash","decisionDigest"))
                or type(r["savedAt"]) is not int or not 0<=r["savedAt"]<=now):
            raise ValueError("invalid_archive_record")
        key=(r["id"],r["language"])
        if key in seen:raise ValueError("duplicate_archive_record")
        seen.add(key)
        values=fields(m,r["candidate"])
        d=decisions.get(key)
        if (now-r["savedAt"]>=ttl or not d or r["decisionDigest"]!=fingerprint(d)
                or r["rawSourceHash"]!=raw_hash(d) or r["sourceHash"]!=d.get("sourceHash")):
            continue
        try:target(m,key[1],values,d)
        except (ValueError,TypeError,KeyError):continue
        rows[key]={**r,"candidate":values}
    return rows


def bounded(m,rows,max_pairs,max_bytes):
    result=empty(m);size=len(m.pilot.encode(result))
    # Keep newest evidence first. The limit never changes a decision.
    ordered=sorted(rows.values(),key=lambda r:(r["savedAt"],r["id"],r["language"]),reverse=True)
    for row in ordered:
        if len(result["entries"])>=max_pairs:break
        added=len(m.pilot.encode(row))+(1 if result["entries"] else 0)
        if size+added>max_bytes:continue
        result["entries"].append(row);size+=added
    if len(m.pilot.encode(result))>max_bytes:raise ValueError("archive_size")
    return result


def restore(m,catalog,review,cache,rows):
    """Provide *candidate input* only for currently selected, exact identities."""
    current=m.decisions(review);seeded=copy.deepcopy(cache);count=0
    # Candidate input never retains unselected IDs after capture. The real
    # planner still builds the exact current generation before saving it.
    active={p["id"] for p in catalog["products"]}
    seeded["entries"]={pid:entry for pid,entry in seeded["entries"].items() if pid in active}
    for p in catalog["products"]:
        pid=p["id"]
        for lang in m.pilot.LANGS:
            d=current.get((pid,lang));r=rows.get((pid,lang))
            if not d or not r or r["decisionDigest"]!=fingerprint(d):continue
            v=fields(m,r["candidate"])
            if not current_pair(m,p,lang,v,d):continue
            q=m.editorial_source(p,review)
            if d.get("sourceHash")!=m.guard.source_hash(q):continue
            if not m.accepted(q,target(m,lang,v,d),lang):continue
            # A different newly generated candidate is NOT the old approval.
            # Only exact hash-bound evidence may replace it.
            entry=seeded["entries"].setdefault(pid,{"sourceHash":m.guard.source_hash(p),"translations":{}})
            old=entry.get("translations",{}).get(lang,{})
            if all(isinstance(old.get(f),dict) and old[f].get("sourceHash")==v[f]["sourceHash"] and old[f].get("text")==v[f]["text"] for f in m.pilot.FIELDS):continue
            entry["sourceHash"]=m.guard.source_hash(p)
            entry.setdefault("translations",{})[lang]=copy.deepcopy(v);count+=1
    return seeded,count


def reconcile(m,catalog,cache,previous,review,archive,now,*,ttl=TTL_SECONDS,max_pairs=MAX_PAIRS,max_bytes=MAX_BYTES):
    current=m.decisions(review)
    rows=prune(m,archive,current,now,ttl,max_pairs,max_bytes)
    active={p["id"] for p in catalog["products"]}
    if (cache.get("schema")!=1 or cache.get("mode")!=m.pilot.MODE or cache.get("production_authorized") is not False
            or not isinstance(cache.get("entries"),dict)):
        raise ValueError("invalid_working_cache")
    if (not isinstance(previous,dict) or previous.get("schema")!=1 or previous.get("site")!=m.SITE
            or previous.get("engine")!=m.ENGINE or previous.get("profileHash")!=m.core.profile_hash(m.PROFILE)
            or previous.get("mode")!=m.MODE or previous.get("production_authorized") is not True
            or previous.get("initial_full_approval") is not True or not isinstance(previous.get("entries"),dict)
            or m.core._review_keys(m.PROFILE,previous) is None):
        raise ValueError("invalid_previous_overlay")
    # Capture only the candidates whose already-published translations are
    # disappearing. Never manufacture a decision from a previous overlay.
    pending={tuple(pair) for pair in previous.get("reviewRequired",[])}
    for pid,entry in previous["entries"].items():
        if pid in active:continue
        old=cache["entries"].get(pid,{})
        if old.get("sourceHash")!=entry.get("rawSourceHash"):continue
        for lang,published in entry.get("translations",{}).items():
            key=(pid,lang);d=current.get(key)
            if not d or key in pending or key in rows:continue
            if (raw_hash(d)!=entry.get("rawSourceHash")
                    or d.get("sourceHash")!=entry.get("correctedSourceHash",entry.get("rawSourceHash"))):continue
            try:
                v=fields(m,old.get("translations",{}).get(lang,{}))
                if target(m,lang,v,d)!=published:continue
            except (ValueError,TypeError,KeyError,AttributeError):continue
            rows[key]={"id":pid,"language":lang,"rawSourceHash":raw_hash(d),"sourceHash":d["sourceHash"],
                       "decisionDigest":fingerprint(d),"savedAt":now,"candidate":v}
    next_archive=bounded(m,rows,max_pairs,max_bytes)
    # Restoration itself is constrained by the exact durable retained set.
    permitted={(r["id"],r["language"]):r for r in next_archive["entries"]}
    seeded,restored=restore(m,catalog,review,cache,permitted)
    return next_archive,seeded,restored


def seed_from_verified_initial(m,catalog,cache,review,evidence,expected_sha256,now):
    """Pure seed proposal for the exact initial candidate cache.

    A future authorized root-side adapter must establish digest provenance,
    ownership and scope before supplying these bytes; no read/access occurs
    here. Historical review package is intentionally *not* accepted.
    """
    if not isinstance(evidence,bytes) or len(evidence)>32*1024*1024 or hashlib.sha256(evidence).hexdigest()!=expected_sha256:
        raise ValueError("initial_evidence_digest")
    initial=json.loads(evidence)
    if initial.get("schema")!=1 or initial.get("mode")!=m.pilot.MODE or initial.get("production_authorized") is not False:
        raise ValueError("initial_evidence_schema")
    current=m.decisions(review);rows={}
    for p in catalog["products"]:
        pid=p["id"];entry=initial["entries"].get(pid,{})
        if entry.get("sourceHash")!=m.guard.source_hash(p):continue
        for lang in m.pilot.LANGS:
            key=pid,lang;d=current.get(key)
            if not d:continue
            try:
                v=fields(m,entry.get("translations",{}).get(lang,{}))
                if not current_pair(m,p,lang,v,d):continue
            except (ValueError,TypeError,KeyError,AttributeError):continue
            rows[key]={"id":pid,"language":lang,"rawSourceHash":raw_hash(d),"sourceHash":d["sourceHash"],
                       "decisionDigest":fingerprint(d),"savedAt":now,"candidate":v}
    return restore(m,catalog,review,cache,rows)
