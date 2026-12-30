"""Private, bounded carry-over of published wording for temporarily absent IDs.

Only text previously published against a current review can be reused. No
merchant rows, commercial data, source text or unedited machine responses.
The manifest, never this file, determines what may be shown.
"""
import hashlib
import json
import os
import re
import stat

NAME="returning-approved.json"
MODE="sevelora-returning-approved-v1"
MAX_BYTES=16_000_000
MAX_PAIRS=1200
TTL=90*86400
HEX=re.compile(r"[a-f0-9]{64}\Z")
PID=re.compile(r"[0-9]+(?:-[0-9]+)?\Z")


class Detached(dict):
    """No target text. Only verifiable against a restored, marked pair."""
    def __init__(self,proof):
        super().__init__(proof["metadata"])
        self.proof=proof


def detach(decision):
    # Older approvals can contain additional annotations. Commit to the
    # complete original, but never transfer annotations or text to a proof.
    if isinstance(decision,Detached):return decision.proof
    fields=("id","language","decision","reviewedFields","sourceHash","rawSourceHash",
            "candidateHash","targetHash")
    meta={k:decision[k] for k in fields if k in decision}
    if (type(meta.get("id")) is not str or not PID.fullmatch(meta["id"])
            or not all(type(meta.get(k)) is str and HEX.fullmatch(meta[k])
                       for k in ("sourceHash","targetHash","candidateHash"))
            or ("rawSourceHash" in meta and not HEX.fullmatch(meta["rawSourceHash"]))):
        return None
    proof={"metadata":meta,"approval":fingerprint(decision)}
    return dict(proof,binding=fingerprint(proof))


def proofs(review):
    items=review.get("returnProofs",[])
    # Up to one catalogue of active, restored decisions, plus at most one
    # catalogue of dormant proofs. Each underlying private text has its own cap.
    if not isinstance(items,list) or len(items)+len(review["approvals"])>2*MAX_PAIRS:
        raise ValueError("invalid_return_proofs")
    for item in items:
        if (type(item) is not dict or set(item)!={"metadata","approval","binding"}
                or type(item["approval"]) is not str or not HEX.fullmatch(item["approval"])
                or type(item["metadata"]) is not dict
                or item["binding"]!=fingerprint(dict(metadata=item["metadata"],approval=item["approval"]))):
            raise ValueError("invalid_return_proof")
        expected=detach(item["metadata"])
        if expected is None or expected["metadata"]!=item["metadata"]:
            raise ValueError("invalid_return_metadata")
        yield Detached(item)


def fingerprint(decision,text=None):
    if isinstance(decision,Detached):
        if text is None:raise ValueError("target_required_for_detached_approval")
        # Callers separately recheck the published target digest against
        # the frozen metadata, and the original fingerprint on both fields.
        return decision.proof["approval"]
    raw=json.dumps(decision,ensure_ascii=False,sort_keys=True,separators=(",",":")).encode()
    return hashlib.sha256(raw).hexdigest()


def empty(m):
    return dict(schema=1,mode=MODE,engine=m.ENGINE,profileHash=m.core.profile_hash(m.PROFILE),
                production_authorized=False,entries=[])


def read_private(m,path):
    if not os.path.lexists(path):return empty(m)
    st=path.lstat()
    if (path.resolve()!=path or not stat.S_ISREG(st.st_mode) or st.st_nlink!=1
            or st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=0o600 or st.st_size>MAX_BYTES):
        raise ValueError("archive_metadata")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,"rb") as stream:
        if os.fstat(fd)!=st:raise ValueError("archive_changed")
        raw=stream.read(MAX_BYTES+1)
    if len(raw)>MAX_BYTES:raise ValueError("archive_size")
    return json.loads(raw)


def bound(m,rows):
    result=empty(m)
    size=len(m.pilot.encode(result))
    for row in sorted(rows.values(),key=lambda r:(r["savedAt"],r["id"],r["language"]),reverse=True):
        if len(result["entries"])>=MAX_PAIRS:break
        n=len(m.pilot.encode(row))+int(bool(result["entries"]))
        if size+n>MAX_BYTES:continue
        size+=n
        result["entries"].append(row)
    if len(m.pilot.encode(result))>MAX_BYTES:raise ValueError("archive_size")
    return result


def matches(m,row,d):
    t=row["text"]
    return (d and row["approval"]==fingerprint(d,t)
            and row["raw"]==d.get("rawSourceHash",d["sourceHash"])
            and row["source"]==d["sourceHash"] and row["candidate"]==d.get("candidateHash")
            and d.get("targetHash")==m.pair_hash(t) and d.get("text",t)==t)


def valid_rows(m,archive,decisions,now):
    header=empty(m)
    if (type(now) is not int or now<0 or type(archive) is not dict or set(archive)!=set(header)
            or type(archive["schema"]) is not int or archive["production_authorized"] is not False
            or any(archive[k]!=header[k] for k in header if k!="entries")
            or type(archive["entries"]) is not list or len(archive["entries"])>MAX_PAIRS
            or len(m.pilot.encode(archive))>MAX_BYTES):
        raise ValueError("archive_scope")
    rows={};seen=set()
    for r in archive["entries"]:
        if (type(r) is not dict or set(r)!={"id","language","raw","source","candidate","approval","text","savedAt"}
                or type(r["id"]) is not str or not PID.fullmatch(r["id"]) or r["language"] not in m.pilot.LANGS
                or type(r["savedAt"]) is not int or not 0<=r["savedAt"]<=now
                or any(type(r[k]) is not str or not HEX.fullmatch(r[k]) for k in ("raw","source","candidate","approval"))
                or type(r["text"]) is not dict or set(r["text"])!=set(m.pilot.FIELDS)
                or any(type(t) is not str or not t.strip() or len(t)>12000 for t in r["text"].values())):
            raise ValueError("archive_record")
        key=r["id"],r["language"]
        if key in seen:raise ValueError("archive_duplicate")
        seen.add(key)
        if now-r["savedAt"]<TTL and matches(m,r,decisions.get(key)):rows[key]=r
    return rows


def capture(m,pid,lang,entry,cache,d,now):
    """Prove the published target and original review binding before pruning."""
    if not d or cache.get("sourceHash")!=entry.get("rawSourceHash"):return None
    t=entry["translations"][lang]
    if type(t) is not dict or set(t)!=set(m.pilot.FIELDS):return None
    row=dict(id=pid,language=lang,raw=entry["rawSourceHash"],
             source=entry.get("correctedSourceHash",entry["rawSourceHash"]),
             approval=fingerprint(d,t),candidate=d.get("candidateHash"),text=t,savedAt=now)
    if not matches(m,row,d) or not HEX.fullmatch(row["candidate"] or ""):return None
    values=cache.get("translations",{}).get(lang,{})
    raw={f:values.get(f,{}).get("text") for f in m.pilot.FIELDS}
    if not all(isinstance(s,str) and s.strip() for s in raw.values()):return None
    if any("returnDecision" in values[f] for f in raw):
        if raw!=t or not all(values[f].get("returnDecision")==row["approval"] for f in raw):return None
    elif (m.pair_hash(raw)!=row["candidate"]
          or d.get("text",{f:m.plain(raw[f],lang) for f in raw})!=t):return None
    return row


def plan(m,catalog,cache,previous,review,archive,now):
    decisions=m.decisions(review)
    rows=valid_rows(m,archive,decisions,now)
    active={p["id"]:p for p in catalog["products"]}
    pending=set(map(tuple,previous.get("reviewRequired",[])))
    for key in pending:rows.pop(key,None)
    for pid,entry in previous["entries"].items():
        if pid in active:
            # Drop evidence only once the returning item was actually published.
            for lang in m.pilot.LANGS:rows.pop((pid,lang),None)
            continue
        old=cache["entries"].get(pid,{})
        for lang in entry.get("translations",{}):
            key=pid,lang
            if key in pending or key in rows or lang not in m.pilot.LANGS:continue
            r=capture(m,pid,lang,entry,old,decisions.get(key),now)
            if r:rows[key]=r
    archive_next=bound(m,rows)
    seeded=dict(cache,entries=dict(cache["entries"]))
    # Do not let a one-field source edit keep half of a restored pair.
    # An unchanged but revoked pair keeps its marker, so the public
    # fallback alone cannot reactivate it.
    for pid,p in active.items():
        old=cache["entries"].get(pid,{})
        if old.get("sourceHash")==m.guard.source_hash(p):continue
        translations=old.get("translations",{})
        kept={lang:v for lang,v in translations.items()
              if not any("returnDecision" in v.get(f,{}) for f in m.pilot.FIELDS)}
        if len(kept)!=len(translations):
            seeded["entries"][pid]=dict(old,translations=kept)
    restored=0
    for row in archive_next["entries"]:
        pid,lang=row["id"],row["language"]
        p=active.get(pid)
        if (not p or p.get("inStock") is not True or pid in previous["entries"]
                or m.guard.source_hash(p)!=row["raw"]):continue
        q=m.editorial_source(p,review)
        if m.guard.source_hash(q)!=row["source"] or not m.accepted(q,row["text"],lang):continue
        old=seeded["entries"].get(pid,{})
        translations=dict(old.get("translations",{}))
        translations[lang]={f:dict(sourceHash=m.pilot.digest([p["brand"],p[f]]),text=row["text"][f],
                                   status="review_required",returnDecision=row["approval"]) for f in m.pilot.FIELDS}
        seeded["entries"][pid]=dict(sourceHash=row["raw"],translations=translations)
        restored+=1
    return archive_next,seeded,restored


def expire(m,private,review,now):
    """Prune on hourly runs even if the supplier snapshot is stale.

    Reserve two hours of margin for the hourly timer's jitter. Invalid
    evidence is never read back into a product or overwritten as valid.
    """
    path=private/NAME
    if not os.path.lexists(path):return
    try:
        prior=read_private(m,path)
        rows=valid_rows(m,prior,m.decisions(review),now)
    except (ValueError,TypeError,KeyError,AttributeError,OSError,RecursionError):
        return
    retained={k:v for k,v in rows.items() if now-v["savedAt"]<TTL-7200}
    updated=bound(m,retained)
    if updated!=prior:m.pilot.save(path,updated)


def checkpoint(m,private,catalog,cache,previous,review,now,check_generation):
    path=private/NAME
    try:
        prior=read_private(m,path)
        updated,seeded,count=plan(m,catalog,cache,previous,review,prior,now)
    except (ValueError,TypeError,KeyError,AttributeError,OSError,RecursionError):
        # A corrupt optional archive can never authorize a translation.
        # Leave it untouched and continue normal translation and review.
        print("SEVELORA_RETURNS=unavailable",flush=True)
        return cache
    check_generation()
    if prior!=updated:
        # A write failure must stop pruning. The hourly retry can still capture
        # the previous approvals from the unmodified cache and public overlay.
        m.pilot.save(path,updated)
        if read_private(m,path)!=updated:raise ValueError("archive_checkpoint_changed")
    check_generation()
    print("SEVELORA_RETURNS="+json.dumps({"retained":len(updated["entries"]),
           "seeded":count},sort_keys=True),flush=True)
    return seeded
