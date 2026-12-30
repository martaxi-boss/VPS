"""Check the previously sealed review plan before a single bounded promotion."""
import base64, datetime, gzip, hashlib, io, json, os, pathlib, re, stat, subprocess, sys
ROOT = pathlib.Path("/var/lib/sevelora-private-review-20261230-2acc3cdaa6aeea7f")
PLAN_SHA = "2acc3cdaa6aeea7f41b80c3c13e6f619af650591729e41648febdb213669591c"
IDS_SHA = "208ece65b1d5670002032d92891a5762d7558945580f9be6a7898d463725b48f"
FILE_SHA = {"source":"d1b486c3547157da5eddbe44eee2558810e2ea9f87469c0e52b872f39a779e07","cache":"e2f64f3851de28b8525e7e0901159908d1e799372b7c8b656a418dcb2a8bf7e9","review":"5aa474422be7e5838cc18ca319d77a9c5d626d3f5b0f891747e2c5590864a5d0","overlay":"6ac16a5e0b522cd18f1d7f4b5e714528c3ee0772f280d18e030b5b3c6210d1f1","queue":"d2878846a2cc659b9499ca924c100140c2364867f8e59163d2f6274224f3be6b","activation":"e09daabfbcb356f40ed1e175516b32690023c26009c7455e8844d54228249381"}
LANGS = ("es","en","fr","de")
FIELDS=("name","description")
MAX_PLAIN=200000
MAX_CIPHER=150000
class Refused(Exception): pass
def need(test, message):
    if not test: raise Refused(message)
def sha(x): return hashlib.sha256(x).hexdigest()
def encode(x): return json.dumps(x,ensure_ascii=False,separators=(",",":")).encode()
def h64(x): return type(x) is str and bool(re.fullmatch("[0-9a-f]{64}",x))
def validate(raw):
    need(0<len(raw)<=MAX_PLAIN and sha(raw)==PLAN_SHA,"PLAN_DIGEST")
    d=json.loads(raw)
    need(type(d) is dict and set(d)=={"schema","engine","production_authorized","reviewedBy","sourceDigest","fileSha256","pendingIdsSha256","excludedPendingPairs","approvals","sourceCorrections"},"PLAN_SCHEMA")
    need(d["schema"]==1 and d["engine"]=="google-languageapp:pt-v1:guard-v1:core-c0c60bd0" and d["production_authorized"] is False and d["fileSha256"]==FILE_SHA and d["sourceDigest"]==FILE_SHA["source"] and d["pendingIdsSha256"]==IDS_SHA and d["excludedPendingPairs"]==32 and type(d["reviewedBy"]) is str,"PLAN_SCOPE")
    rows=d["approvals"]
    need(type(rows) is list and len(rows)==56,"PAIR_COUNT")
    for a in rows:
        need(type(a) is dict and set(a)=={"id","language","rawSourceHash","sourceHash","candidateHash","targetHash","decision","reviewedFields","text"},"PAIR_SCHEMA")
        need(type(a["id"]) is str and a["language"] in LANGS and a["decision"]=="approved" and a["reviewedFields"]==list(FIELDS) and all(h64(a[k]) for k in ("rawSourceHash","sourceHash","candidateHash","targetHash")),"PAIR_SCOPE")
        t=a["text"]
        need(type(t) is dict and set(t)==set(FIELDS) and all(type(t[f]) is str and t[f] for f in FIELDS) and sha(encode([t[f] for f in FIELDS]))==a["targetHash"],"TARGET_DIGEST")
    pairs={(a["id"],a["language"]) for a in rows}; ids={a[0] for a in pairs}
    need(len(ids)==14 and len(pairs)==56 and pairs=={(i,l) for i in ids for l in LANGS} and sha(encode(sorted(ids)))==IDS_SHA,"ID_SCOPE")
    fixes=d["sourceCorrections"]
    need(type(fixes) is dict and len(fixes)==1 and set(fixes)<=ids,"CORRECTION_SCOPE")
    for i,c in fixes.items():
        need(type(c) is dict and set(c)=={"rawSourceHash","proposedSourceHash","source"} and h64(c["rawSourceHash"]) and h64(c["proposedSourceHash"]),"CORRECTION_SCHEMA")
        need(all(a["rawSourceHash"]==c["rawSourceHash"] and a["sourceHash"]==c["proposedSourceHash"] for a in rows if a["id"]==i),"CORRECTION_HASH")
    return d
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
def open_seal(root,owner,cert_sha,cipher_sha,cipher):
    directory(root.parent,owner); directory(root,owner,0o700)
    need(sha(read(root/"recipient.crt",owner,16384))==cert_sha,"RECIPIENT_DIGEST")
    read(root/"recipient.key",owner,16384)
    need(0<len(cipher)<=MAX_CIPHER and sha(cipher)==cipher_sha,"CIPHER_DIGEST")
    meta=subprocess.run(["/usr/bin/openssl","cms","-cmsout","-print","-inform","DER","-noout"],input=cipher,capture_output=True,timeout=15,check=True).stdout
    need(b"id-smime-ct-authEnvelopedData" in meta and meta.count(b"d.ktri:")==1 and b"rsaesOaep" in meta and b"aes-256-gcm" in meta,"CIPHER_FORMAT")
    raw=subprocess.run(["/usr/bin/openssl","cms","-decrypt","-binary","-inform","DER","-recip",str(root/"recipient.crt"),"-inkey",str(root/"recipient.key")],input=cipher,capture_output=True,timeout=15,check=True).stdout
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as z: plain=z.read(MAX_PLAIN+1)
    return validate(plain)

EXPECTED_RUNTIME={"sevelora-google-daily.py":"43f2c4ca895afccfcdc5500ca83475f37783298d","sevelora-google-pilot.py":"83dce1b8a0dc5ae1402958e363c3923191336731","sevelora-google-promote.py":"68cf0a3712e6e7e05759d96294becc85928a9e1f","sevelora-google-review-proposals.py":"ae1951219ff912fb92af55e57c234bab754e9a7a","sevelora-translation-integrity.py":"3b4a8e645f355005fbc13e9e194e3a1374817e52","sevelora_google_core/__init__.py":"aa67cbbaa558632066d57a4cd3d3ba48b60e3838","sevelora_google_core/content_localization.py":"d91675b3c7c37a33d74b4599b94b8dcc0805145d","sevelora_google_core/language_policy.py":"1e5bef1c413543bcc9552cd3d788232775558ae2"}
import contextlib, fcntl, importlib.util, pwd, tempfile, time
from xml.etree import ElementTree as ET

CERT="c1d869bddca8a2d89b1d29b78a1fe242be832cbde25da227231f798a39068c04"
CIPHER="b02989569bb1a20889490337954ff88b89dc157cb3f10ec8be71c3421174a5b2"
SITE=pathlib.Path("/srv/projects/Sexshop")
ORDER=("review","queue","overlay")
def preview(daily,doc,batch):
    m=daily.m
    source,cache,review,overlay,queue=(doc[k] for k in ("source","cache","review","overlay","queue"))
    need(daily.validated_previous(overlay) and doc["activation"]=={"schema":1,"engine":m.ENGINE,"enabled":True},"ACTIVATION")
    need(batch["engine"]==m.ENGINE and len(source["products"])==298,"BASELINE")
    before,rep=m.build(source,cache,review,overlay,require_complete=False)
    need(before==overlay and rep["approved_pairs"]==1104 and rep["pending_pairs"]==88,"BASELINE_COUNTS")
    rows={p["id"]:p for p in source["products"]}
    pending=set(map(tuple,before["reviewRequired"]))
    key=lambda a:(a["id"],a["language"])
    scope=set(map(key,batch["approvals"]))
    need(len(scope)==56 and scope<pending and set(map(key,queue["records"]))==pending,"PENDING_SCOPE")
    # Only current, previously approved decisions are carried forward. The original
    # manifest is retained independently, including archived decisions for retired IDs.
    old=m.decisions(review)
    kept=[a for (i,l),a in old.items() if i in rows and (i,l) not in pending and
          a.get("targetHash")==m.pair_hash(before["entries"][i]["translations"][l])]
    corrections={i:a for i,a in review.get("sourceCorrections",{}).items() if i in rows
                 and m.editorial_source(rows[i],review) is not rows[i]}
    for i,fix in batch["sourceCorrections"].items():
        need(i in rows and (i not in corrections or corrections[i]==fix),"CORRECTION_CONFLICT")
        corrections[i]=fix
    merged={**review,"approvals":kept+batch["approvals"],"sourceCorrections":corrections}
    for a in batch["approvals"]:
        i,l=key(a);p=rows[i];q=m.editorial_source(p,merged);raw=m.candidate(p,cache,l)
        need(raw and a["rawSourceHash"]==m.guard.source_hash(p) and a["sourceHash"]==m.guard.source_hash(q)
             and a["candidateHash"]==m.pair_hash(raw) and a["targetHash"]==m.pair_hash(a["text"])
             and m.accepted(q,a["text"],l),"PAIR_HASH_OR_GUARD")
    new,report=m.build(source,cache,merged,overlay,require_complete=False)
    need(report["approved_pairs"]==1160 and set(map(tuple,new["reviewRequired"]))==pending-scope,"PREVIEW_DELTA")
    for i,entry in before["entries"].items():
        if not any((i,l) in scope for l in LANGS):
            need(new["entries"][i]==entry,"EXISTING_ENTRY_CHANGED")
    for a in batch["approvals"]:
        need(new["entries"][a["id"]]["translations"][a["language"]]==a["text"],"TEXT_CHANGED")
    q=daily.review_queue(source,cache,{**new,"editorialReview":merged})
    q["sourceCatalogSha256"]=queue["sourceCatalogSha256"]
    need(len(q["records"])==32 and all(q["counts"][l]["approved"]==290 for l in LANGS),"QUEUE_DELTA")
    need(q["records"]==[a for a in queue["records"] if key(a) not in scope],"NEWER_PAIRS_CHANGED")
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

def canary(catalog,overlay,after):
    def get(path):
        return subprocess.run(["/usr/bin/curl","--disable","-fsS","--noproxy","*","--max-time","5",
           "--resolve","sevelora.eu:443:127.0.0.1","https://sevelora.eu"+path],
           capture_output=True,check=True,timeout=7).stdout
    rows={p["id"]:p for p in catalog["products"]}
    sitemap=ET.fromstring(get("/sitemap-search.xml"))
    locs=[e.text for e in sitemap.iter() if e.tag.endswith("}loc")]
    need(len(locs)==len(set(locs))==(1835 if after else 1779),"SITEMAP_COUNT")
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

def run_batch(lock):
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
    batch=open_seal(ROOT,0,CERT,CIPHER,read(ROOT/"sealed.cms",0,MAX_CIPHER))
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
        before={}
        for k,p in paths.items():
            need(p.resolve()==p and p.is_file() and p.stat().st_size<=32*1024*1024 and p.stat().st_nlink==1
                 and p.stat().st_uid in (0,uid) and not p.stat().st_mode&0o022,"INPUT_METADATA")
            before[k]=p.read_bytes()
            need(sha(before[k])==FILE_SHA[k],"DIGEST_"+k.upper())
        catalog,digest=daily.fresh_catalog(paths["source"])
        need(digest==FILE_SHA["source"],"SOURCE_CHANGED")
        doc={k:json.loads(v) for k,v in before.items()}
        after=preview(daily,doc,batch)
        canary(catalog,doc["overlay"],False)
        def verify(new):canary(catalog,after["overlay"] if new else doc["overlay"],new)
        apply(paths,before,{k:encode(v) for k,v in after.items()},ROOT/"pre-publish",verify,guard)
    print("REVIEW_PUBLISHED_56_PRESERVED_1104_PENDING_32_SITEMAP_1835",flush=True)
