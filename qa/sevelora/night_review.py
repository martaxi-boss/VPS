"""Protected incremental review. The reviewer supplies every explicit decision."""
import base64, datetime, gzip, hashlib, io, json, os, pathlib, re, stat, subprocess, sys
import contextlib, fcntl, importlib.util, pwd, tempfile, time
from zoneinfo import ZoneInfo
from xml.etree import ElementTree as ET

SITE=pathlib.Path("/srv/projects/Sexshop")
ORDER=("review","queue","overlay")
REVIEWER="delegated-semantic-review-v1"
LIMIT=16
WINDOW=3600
LANGS = ("es","en","fr","de")
FIELDS=("name","description")
MAX_PLAIN=8000000
MAX_CIPHER=2000000
class Refused(Exception): pass
def need(test, message):
    if not test: raise Refused(message)
def sha(x): return hashlib.sha256(x).hexdigest()
def encode(x): return json.dumps(x,ensure_ascii=False,separators=(",",":")).encode()
def h64(x): return type(x) is str and bool(re.fullmatch("[0-9a-f]{64}",x))
def directory(p,owner,mode=None):
    need(p.resolve()==p and p.is_dir() and not p.is_symlink(),"UNSAFE_DIRECTORY")
    s=p.stat()
    need(s.st_uid==owner and ((stat.S_IMODE(s.st_mode)==mode) if mode is not None else not s.st_mode&0o022),"UNSAFE_DIRECTORY")
def read(p,owner,maxsize):
    need(p.resolve()==p and not p.is_symlink(),"UNSAFE_FILE")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==owner and stat.S_IMODE(s.st_mode)==0o600 and 0<s.st_size<=maxsize and s.st_nlink==1,"UNSAFE_FILE")
        return f.read(maxsize+1)
def sync_directory(p):
    fd=os.open(p,os.O_DIRECTORY|os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)
EXPECTED_RUNTIME={"sevelora-google-daily.py":"8ae486b9d61bb65893f1ff1c8c3e98af43247e1d","sevelora-google-pilot.py":"83dce1b8a0dc5ae1402958e363c3923191336731","sevelora-google-promote.py":"4e820ad12017336d26e524efe461bbb8bda69bb1","sevelora-google-review-proposals.py":"ae1951219ff912fb92af55e57c234bab754e9a7a","sevelora-translation-integrity.py":"3b4a8e645f355005fbc13e9e194e3a1374817e52","sevelora_google_core/__init__.py":"aa67cbbaa558632066d57a4cd3d3ba48b60e3838","sevelora_google_core/content_localization.py":"d91675b3c7c37a33d74b4599b94b8dcc0805145d","sevelora_google_core/language_policy.py":"1e5bef1c413543bcc9552cd3d788232775558ae2","sevelora-google-returns.py":"f9c99f64debe5bc2669bf7ff9f1da759c5194129"}

def unique(items):
    result=dict(items)
    need(len(result)==len(items),"DUPLICATE_FIELD")
    return result

def parse(raw):
    need(0<len(raw)<=MAX_PLAIN,"MESSAGE_SIZE")
    return json.loads(raw,object_pairs_hook=unique)

def openssl(*args,data=b""):
    return subprocess.run(["/usr/bin/openssl",*args],input=data,capture_output=True,timeout=25,check=True).stdout

def keys(folder):
    key,cert=(folder/n for n in ("recipient.key","recipient.crt"))
    openssl("req","-x509","-newkey","rsa:3072","-nodes","-days","1","-subj","/CN=Editorial review",
            "-keyout",str(key),"-out",str(cert))
    return key.read_bytes(),cert.read_bytes()

def seal(data,cert):
    need(0<len(cert)<=8192 and re.fullmatch(rb"-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE-----\n",cert),"CERTIFICATE")
    raw=encode(data)
    need(len(raw)<=MAX_PLAIN,"PAYLOAD_SIZE")
    with tempfile.TemporaryDirectory() as tmp:
        path=pathlib.Path(tmp)/"recipient.crt"
        path.write_bytes(cert)
        meta=openssl("x509","-noout","-in",str(path),"-text","-checkend","3600")
        need(b"Public Key Algorithm: rsaEncryption" in meta and b"Public-Key: (3072 bit)" in meta,"CERT_KEY")
        out=openssl("cms","-encrypt","-binary","-outform","DER","-aes-256-gcm","-recip",str(path),
                    "-keyopt","rsa_padding_mode:oaep","-keyopt","rsa_oaep_md:sha256",data=gzip.compress(raw))
    need(0<len(out)<=MAX_CIPHER,"CIPHER_SIZE")
    return out

def unseal(data,key):
    need(0<len(data)<=MAX_CIPHER,"CIPHER_SIZE")
    meta=openssl("cms","-cmsout","-print","-inform","DER","-noout",data=data)
    need(b"id-smime-ct-authEnvelopedData" in meta and meta.count(b"d.ktri:")==1 and
         b"rsaesOaep" in meta and b"aes-256-gcm" in meta,"CIPHER_FORMAT")
    with tempfile.TemporaryDirectory() as tmp:
        path=pathlib.Path(tmp)/"recipient.key"
        path.write_bytes(key)
        raw=openssl("cms","-decrypt","-binary","-inform","DER","-inkey",str(path),data=data)
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
        return parse(stream.read(MAX_PLAIN+1))

def check_request(r):
    need(type(r) is dict,"REQUEST")
    action=r.get("action")
    if action=="probe":
        need(r=={"action":"probe"},"PROBE")
        return
    need(action in ("read","publish") and h64(r["nonce"]) and type(r["issued"]) is int
         and 0<=time.time()-r["issued"]<WINDOW and type(r["offset"]) is int and 0<=r["offset"]<300,"SCOPE")
    extra={"certificate"} if action=="read" else {"blob","sha256"}
    need(set(r)=={"action","issued","nonce","offset"}|extra,"REQUEST_KEYS")
    if action=="read":
        seal({"test":True},r["certificate"].encode("ascii"))
    else:
        need(h64(r["sha256"]) and re.fullmatch("[0-9a-f]{40}",r["blob"]),"BLOB")

def snapshot(r,before,secret):
    return sha(encode([REVIEWER,secret,r["nonce"],r["issued"],r["offset"],
                       sorted((k,sha(v)) for k,v in before.items())]))

def technical_accept(m,source,pair,lang):
    # Same gate for preview and the encrypted reviewer hints; never approval.
    return (m.accepted(source,pair,lang) and
            all(m.guard.number_sequence(source[f])==m.guard.number_sequence(pair[f]) for f in FIELDS))

def eligible(d,doc,offset):
    m=d.m
    source,cache,review,overlay,queue=(doc[k] for k in ("source","cache","review","overlay","queue"))
    need(d.validated_previous(overlay) and doc["activation"]=={"schema":1,"engine":m.ENGINE,"enabled":True},"ACTIVATION")
    before,rep=m.build(source,cache,review,overlay,require_complete=False)
    computed=d.review_queue(source,cache,{**before,"editorialReview":review})
    computed["sourceCatalogSha256"]=cache["sourceCatalogSha256"]
    need(before==overlay and queue==computed and rep["pending_pairs"]==len(queue["records"]),"BASELINE")
    products={p["id"]:p for p in source["products"]}
    groups={}
    for row in queue["records"]:
        i,l=row["id"],row["language"]
        p=products[i]
        if p.get("inStock") is not True or row["status"]=="missing_candidate":continue
        inputs=cache["entries"][i]["translations"][l]
        if any("returnDecision" in inputs.get(f,{}) for f in FIELDS):continue
        q=m.editorial_source(p,review)
        group=groups.setdefault(i,dict(id=i,brand=p["brand"],source={f:q[f] for f in FIELDS},
            rawSourceHash=m.guard.source_hash(p),sourceHash=m.guard.source_hash(q),candidates={}))
        pair=m.candidate(p,cache,l)
        need(pair and row["candidateHash"]==m.pair_hash(pair),"CANDIDATE")
        # Queue status describes the formatting proposal, not necessarily
        # the raw machine text. Carry both over the encrypted channel only.
        proposed=row.get("proposedText",pair)
        need(row["proposedTargetHash"]==m.pair_hash(proposed),"PROPOSAL")
        group["candidates"][l]=dict(text=pair,candidateHash=row["candidateHash"],status=row["status"],
            reviewText=proposed,formatChanges=row["formatChanges"],
            rawPasses=technical_accept(m,q,pair,l),reviewPasses=technical_accept(m,q,proposed,l))
    return list(groups.values())[offset:offset+LIMIT],len(groups)

def pairkey(row):
    return row["id"],row["language"]

def preview(d,core,doc,groups,batch,challenge,*,now=None):
    m=d.m
    source,cache,review,before,queue=(doc[k] for k in ("source","cache","review","overlay","queue"))
    products={p["id"]:p for p in source["products"]}
    need(set(batch)=={"receipt","corrections"} and type(batch["corrections"]) is dict,"BATCH")
    receipt=batch["receipt"]
    scope=set(map(pairkey,receipt["decisions"]))
    ids={i for i,l in scope}
    pending=set(map(tuple,before["reviewRequired"]))
    need(set(batch["corrections"])<=ids and scope<=pending and len(ids)<=LIMIT,"PENDING_SCOPE")
    old=m.decisions(review)
    corrections=dict(review.get("sourceCorrections",{}))
    for i,fix in batch["corrections"].items():
        p=products[i]
        need(all((i,l) in scope for l in LANGS) and m.editorial_source(p,review) is p
             and type(fix) is dict and set(fix)==set(FIELDS),"CORRECTION_SCOPE")
        for f,limit in zip(FIELDS,(500,12000)):
            need(m.guard.safe_translation(p[f],fix[f],p["brand"],limit)
                 and m.guard.number_sequence(p[f])==m.guard.number_sequence(fix[f])
                 and m.guard.preserve_brand_spelling(p[f],fix[f],p["brand"])==fix[f],"CORRECTION_GUARD")
        q=dict(fix,id=i,brand=p["brand"])
        corrections[i]=dict(rawSourceHash=m.guard.source_hash(p),proposedSourceHash=m.guard.source_hash(q),source=q)
    # Retain absent decisions while capacity permits. Never evict an active key.
    def trim(mapping,limit,active):
        for k in list(mapping):
            if len(mapping)<=limit:break
            if not active(k):del mapping[k]
        need(len(mapping)<=limit,"MANIFEST_CAPACITY")
        return mapping
    merged={**review,"sourceCorrections":trim(corrections,300,lambda i:i in products)}
    current={g["id"]:m.editorial_source(products[g["id"]],merged) for g in groups}
    index=[dict(id=g["id"],language=l,sourceHash=m.guard.source_hash(current[g["id"]]),
                candidateHash=c["candidateHash"],status="unreviewed" if c["status"]=="structurally_clean" else c["status"])
           for g in groups for l,c in g["candidates"].items()]
    def accept(key,text):
        p=current[key[0]]
        return technical_accept(m,p,text,key[1])
    try:
        checked=core.bind_review(index,receipt,snapshot=challenge,reviewer=REVIEWER,fields=FIELDS,
                                 target_hash=m.pair_hash,accept=accept)
    except ValueError as exc:
        # Fixed, non-commercial error classes; never log exception text.
        code={"Missing review policy":"REVIEW_POLICY",
              "Wrong review scope":"REVIEW_SCOPE",
              "Ambiguous pending pair":"REVIEW_DUPLICATE",
              "Decision outside current pending set":"REVIEW_BINDING",
              "Unverified final text":"REVIEW_TEXT"}.get(str(exc),"REVIEW_GATE")
        raise Refused(code) from None
    for a in checked:
        i,l=pairkey(a)
        old[i,l]={**a,"rawSourceHash":m.guard.source_hash(products[i]),"reviewedFields":list(FIELDS)}
    # When all slots are occupied, keep separate proof metadata only for
    # decisions bound to an existing, unexpired, privately held target.
    valid=m.returns.valid_rows(m,doc.get("archive",m.returns.empty(m)),old,
                                int(time.time()) if now is None else now)
    active=[]
    proofs=[]
    for (i,l),decision in old.items():
        if i not in products:
            if (i,l) in valid:
                proof=m.returns.detach(decision)
                if proof is not None:proofs.append(proof)
            continue
        if isinstance(decision,m.returns.Detached):
            entry=before["entries"].get(i,{})
            target=entry.get("translations",{}).get(l)
            if not target:continue
            inputs=cache["entries"][i]["translations"][l]
            need(all(inputs[f].get("returnDecision")==m.returns.fingerprint(decision,target)
                     for f in FIELDS),"RECOVERY_BINDING")
            proofs.append(m.returns.detach(decision))
            continue
        active.append(decision)
    merged["approvals"]=active
    merged["returnProofs"]=proofs
    new,report=m.build(source,cache,merged,before,require_complete=False)
    need(set(map(tuple,new["reviewRequired"]))==pending-scope and set(new["entries"])==set(before["entries"]),"DELTA")
    for i,e in before["entries"].items():
        after=new["entries"][i]
        need(all(after["translations"].get(l)==v for l,v in e["translations"].items()),"PRIOR_TRANSLATION")
        if i not in batch["corrections"]:
            need({**after,"translations":e["translations"]}==e,"SOURCE_CHANGED")
    for a in checked:
        need(new["entries"][a["id"]]["translations"][a["language"]]==a["text"],"TEXT_CHANGED")
    q=d.review_queue(source,cache,{**new,"editorialReview":merged})
    q["sourceCatalogSha256"]=queue["sourceCatalogSha256"]
    need(q["records"]==[a for a in queue["records"] if pairkey(a) not in scope],"QUEUE_DELTA")
    repeat,_=m.build(source,cache,merged,new,require_complete=False)
    need(repeat==new,"NOT_IDEMPOTENT")
    return dict(review=merged,overlay=new,queue=q)

def write_same(path,data):
    st=path.lstat()
    need(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o600,"TARGET_METADATA")
    fd,tmp=tempfile.mkstemp(dir=path.parent,prefix=".approved-batch-")
    try:
        with os.fdopen(fd,"wb") as f:
            os.fchown(f.fileno(),st.st_uid,st.st_gid)
            os.fchmod(f.fileno(),0o600)
            f.write(data);f.flush();os.fsync(f.fileno())
        os.replace(tmp,path);sync_directory(path.parent)
    finally:
        if os.path.lexists(tmp):os.unlink(tmp)

def apply(paths,before,after,backup,verify,guard):
    need(set(after)==set(ORDER) and not os.path.lexists(backup),"BACKUP_ALREADY_EXISTS")
    backup.mkdir(mode=0o700)
    for k in ORDER:
        with (backup/k).open("xb") as f:
            os.fchmod(f.fileno(),0o600);f.write(before[k]);f.flush();os.fsync(f.fileno())
        need((backup/k).read_bytes()==before[k],"BACKUP_MISMATCH")
    sync_directory(backup);sync_directory(backup.parent)
    def same(expected):
        return all(p.resolve()==p and p.read_bytes()==expected[k] for k,p in paths.items())
    guard()
    need(same(before),"INPUTS_MOVED")
    touched=[]
    try:
        for k in ORDER:
            touched.append(k)
            write_same(paths[k],after[k])
        need(same({**before,**after}),"READBACK")
        verify(True);guard()
        need(same({**before,**after}),"INPUTS_MOVED_AFTER")
    except BaseException as ex:
        for k in reversed(touched):
            p=paths[k]
            need(p.resolve()==p and p.read_bytes() in (before[k],after[k]),"ROLLBACK_CONFLICT")
            if p.read_bytes()!=before[k]:write_same(p,before[k])
        need(same(before),"ROLLBACK_READBACK")
        verify(False)
        raise Refused("ROLLBACK_VERIFIED") from ex

def canary(catalog,overlay):
    def get(path):
        return subprocess.run(["/usr/bin/curl","--disable","-fsS","--noproxy","*","--max-time","5",
           "--resolve","sevelora.eu:443:127.0.0.1","https://sevelora.eu"+path],
           capture_output=True,check=True,timeout=7).stdout
    rows={p["id"]:p for p in catalog["products"]}
    sitemap=ET.fromstring(get("/sitemap-search.xml"))
    locs=[e.text for e in sitemap.iter() if e.tag.endswith("}loc")]
    categories={slug for p in rows.values() for slug in p["categories"]}
    fixed=4+(1+len(LANGS))*(4+len(categories))
    total=fixed+(1+len(LANGS))*len(rows)-len(overlay["reviewRequired"])
    need(len(locs)==len(set(locs))==total,"SITEMAP_COUNT")
    need(not any(v.startswith("https://sevelora.eu/produto/") for v in locs),"SITEMAP_ALIAS")
    for l in ("pt-PT",*LANGS):
        d=json.loads(get("/api/catalogo?lang="+l))
        need(d["updatedAt"]==catalog["updatedAt"] and len(d["products"])==len(rows)
             and {p["id"] for p in d["products"]}==set(rows),"API_SNAPSHOT")
        approved=set()
        for p in d["products"]:
            i=p["id"];raw=rows[i];e=overlay["entries"][i]
            trans=e["translations"].get(l)
            if trans:approved.add(i)
            target=trans or (e.get("editorialSource",raw) if l=="pt-PT" else raw)
            need(all(p.get(k)==target[k] for k in FIELDS)
                 and p.get("contentLanguage","pt-PT")== (l if trans else "pt-PT")
                 and all(p[k]==raw[k] for k in ("price","categories","affiliateUrl","inStock")),"API_TEXT_OR_OFFER")
        prefix="https://sevelora.eu/"+("pt" if l=="pt-PT" else l)+"/produto/"
        need({v[len(prefix):] for v in locs if v.startswith(prefix)}==(set(rows) if l=="pt-PT" else approved),"SITEMAP_SET")

def serve(lock,core,request,cipher):
    need(os.geteuid()==0 and SITE.resolve()==SITE,"ROOT_REQUIRED")
    os.umask(0o077)
    uid=pwd.getpwnam("ubuntu").pw_uid
    priv=SITE/".private/google-localization";runtime=SITE/".private/google-localization-runtime"
    directory(runtime,0);directory(runtime/"sevelora_google_core",0)
    for name,want in EXPECTED_RUNTIME.items():
        p=runtime/name;st=p.lstat()
        need(p.resolve()==p and p.is_file() and st.st_uid==0 and not st.st_mode&0o022,"RUNTIME_PATH")
        raw=p.read_bytes()
        need(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want,"RUNTIME_DIGEST")
    sys.path.insert(0,str(runtime))
    spec=importlib.util.spec_from_file_location('active_daily',runtime/'sevelora-google-daily.py')
    daily=importlib.util.module_from_spec(spec);spec.loader.exec_module(daily)
    paths=dict(source=SITE/"data/vivelavita-catalog.json",cache=priv/"candidates.json",review=priv/"review.json",
               overlay=SITE/"data/localization/vivelavita-catalog.json.translations.json",
               queue=priv/"review-queue.json",activation=priv/"activation.json")
    io_=lock.Live();s=io_.observe();lock.plan(s,io_.now(),True);io_.canary(s)
    def guard():
        lock.compare(s,io_.observe(),io_.now(),True)
    with lock.exclusive(io_.lock,s["lock"]),contextlib.ExitStack() as stack:
        guard()
        for target in (priv/"refresh",paths["cache"],paths["overlay"]):
            f=pathlib.Path(str(target)+".lock")
            need(f.resolve()==f and f.is_file() and f.stat().st_uid==uid and f.stat().st_nlink==1,"LOCK_PATH")
            h=stack.enter_context(f.open("rb"))
            fcntl.flock(h,fcntl.LOCK_EX|fcntl.LOCK_NB)
        archive=priv/daily.m.returns.NAME
        present=os.path.lexists(archive)
        if present:
            read(archive,uid,daily.m.returns.MAX_BYTES)
            paths["archive"]=archive
        def stable_archive():
            need(os.path.lexists(archive)==present,"ARCHIVE_MOVED")
            guard()
        before={}
        for k,p in paths.items():
            need(p.resolve()==p and p.is_file() and p.stat().st_size<=32*1024*1024 and p.stat().st_nlink==1
                 and p.stat().st_uid in (0,uid) and not p.stat().st_mode&0o022,"INPUT_METADATA")
            before[k]=p.read_bytes()
        check_request(request)
        cat,digest=daily.fresh_catalog(paths["source"])
        zone=ZoneInfo("Europe/Lisbon")
        updated=datetime.datetime.fromisoformat(cat["updatedAt"].replace("Z","+00:00"))
        need(updated.astimezone(zone).date()==datetime.datetime.now(zone).date() and digest==sha(before["source"]),"DAY")
        doc={k:json.loads(v) for k,v in before.items()}
        need(doc["cache"]["sourceCatalogSha256"]==digest,"CACHE_CHANGED")
        groups,total=eligible(daily,doc,request.get("offset",0))
        pending=len(doc["queue"]["records"])
        canary(cat,doc["overlay"])
        guard()
        def report(n):
            print("NIGHT_REVIEW_OK products=%d pending=%d eligible_products=%d published=%d remaining=%d" %
                  (len(cat["products"]),pending,total,n,pending-n),flush=True)
        if request["action"]=="probe":
            report(0)
            return
        keyfile=pathlib.Path("/run")/("sevelora-review-"+request["nonce"]+".key")
        directory(keyfile.parent,0)
        if request["action"]=="read":
            cert=b""
            secret=""
            if groups:
                with tempfile.TemporaryDirectory(dir="/run") as tmp:
                    key,cert=keys(pathlib.Path(tmp))
                secret=sha(key)
                with keyfile.open("xb") as f:
                    os.fchmod(f.fileno(),0o600)
                    f.write(key)
                try:
                    subprocess.run(["/usr/bin/systemd-run","--quiet","--collect","--on-active=65m",
                        "/usr/bin/rm","-f","--",str(keyfile)],capture_output=True,timeout=10,check=True)
                except BaseException:
                    keyfile.unlink()
                    raise
            data=dict(snapshot=snapshot(request,before,secret),nonce=request["nonce"],groups=groups,
                      pending=pending,eligible=total,recipient=cert.decode("ascii"))
            sealed=seal(data,request["certificate"].encode("ascii"))
            guard()
            need(all(p.read_bytes()==before[k] for k,p in paths.items()),"MOVED")
            sys.stdout.buffer.write(sealed)
            return
        need(groups and sha(cipher)==request["sha256"],"PUBLICATION_SCOPE")
        key=read(keyfile,0,8192)
        batch=unseal(cipher,key)
        after=preview(daily,core,doc,groups,batch,snapshot(request,before,sha(key)))
        check_request(request)
        def verify(new):canary(cat,after["overlay"] if new else doc["overlay"])
        # The private, transient rollback copy survives an unverified failure.
        backup=pathlib.Path(tempfile.mkdtemp(prefix="sevelora-night-",dir="/run"))
        keyfile.unlink()
        apply(paths,before,{k:encode(v) for k,v in after.items()},backup/"previous",verify,stable_archive)
        for k in ORDER:(backup/"previous"/k).unlink()
        (backup/"previous").rmdir()
        backup.rmdir()
        report(pending-len(after["queue"]["records"]))

def make_batch(bundle,answers):
    need(type(answers) is list and 0<len(answers)<=LIMIT*len(LANGS),"NO_DECISIONS")
    groups={g["id"]:g for g in bundle["groups"]}
    corrections={}
    rows=[]
    for a in answers:
        need(type(a) is dict and set(a)=={"id","language","checks","decision","text","pt"}
             and a["decision"]=="approved" and a["checks"]==["meaning","language","facts"],"EXPLICIT_REVIEW")
        i,l=pairkey(a)
        group=groups[i]
        candidate=group["candidates"][l]
        need(type(a["text"]) is dict and set(a["text"])==set(FIELDS),"TARGET_FIELDS")
        # An unchanged proposal already known to fail must not need a
        # production attempt. Edited text (or corrected PT) still requires
        # the full independent server gate; these hints grant no approval.
        if a["pt"] is None:
            need(not (a["text"]==candidate["text"] and candidate.get("rawPasses") is False),
                 "RAW_TEXT_NEEDS_CORRECTION")
            need(not (a["text"]==candidate.get("reviewText") and candidate.get("reviewPasses") is False),
                 "PROPOSED_TEXT_NEEDS_CORRECTION")
        source=group["sourceHash"]
        if a["pt"] is not None:
            pt=a["pt"]
            need(type(pt) is dict and set(pt)==set(FIELDS) and corrections.setdefault(i,pt)==pt,"PT_FIELDS")
            source=sha(encode([pt["name"],pt["description"],group["brand"]]))
        rows.append(dict(id=i,language=l,decision=a["decision"],checks=a["checks"],reviewedFields=sorted(FIELDS),
             sourceHash=source,candidateHash=candidate["candidateHash"],targetHash=sha(encode([a["text"][f] for f in FIELDS])),
             text=a["text"]))
    need(len(set(map(pairkey,rows)))==len(rows),"DUPLICATE")
    for i,pt in corrections.items():
        need({a["language"] for a in answers if a["id"]==i and a["pt"]==pt}==set(LANGS),"PT_REQUIRES_ALL")
    return dict(receipt=dict(snapshot=bundle["snapshot"],reviewedBy=REVIEWER,decisions=rows),corrections=corrections)

def client(args):
    import zipfile
    os.umask(0o077)
    action=args[0]
    root=pathlib.Path.cwd()
    directory(root,os.geteuid(),0o700)
    def save(name,data):
        with (root/name).open("xb") as f:f.write(data)
    if action=="init":
        need(not any(root.iterdir()),"NEW_PRIVATE_DIRECTORY_REQUIRED")
        _,cert=keys(root)
        r=dict(action="read",nonce=os.urandom(32).hex(),issued=int(time.time()),
               offset=int(args[1]) if len(args)>1 else 0,certificate=cert.decode("ascii"))
        check_request(r)
        save("request.json",encode(r))
        return
    r=parse((root/"request.json").read_bytes())
    check_request(r)
    if action=="open":
        with zipfile.ZipFile(args[1]) as z:
            need(z.namelist()==["sealed.cms"] and z.infolist()[0].file_size<=MAX_CIPHER,"ARTIFACT")
            data=unseal(z.read("sealed.cms"),read(root/"recipient.key",os.geteuid(),8192))
        need(data["nonce"]==r["nonce"] and h64(data["snapshot"]),"WRONG_REQUEST")
        save("private.json",encode(data))
        (root/"recipient.key").unlink()
        print("pending=%d eligible=%d selected=%d"%(data["pending"],data["eligible"],len(data["groups"])))
        return
    need(action=="seal","COMMAND")
    data=parse((root/"private.json").read_bytes())
    need(data["nonce"]==r["nonce"],"WRONG_REQUEST")
    batch=make_batch(data,parse((root/"answers.json").read_bytes()))
    cipher=seal(batch,data["recipient"].encode("ascii"))
    blob=hashlib.sha1(b"blob "+str(len(cipher)).encode()+b"\0"+cipher).hexdigest()
    publish=dict(r,action="publish",blob=blob,sha256=sha(cipher))
    del publish["certificate"]
    check_request(publish)
    save("reply.b64",base64.b64encode(cipher))
    save("publish.json",encode(publish))

if __name__=="__main__":
    client(sys.argv[1:])
