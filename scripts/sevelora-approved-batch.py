"""Check the previously sealed review plan before a single bounded promotion."""
import base64, datetime, gzip, hashlib, io, json, os, pathlib, re, stat, subprocess, sys
ROOT = pathlib.Path("/var/lib/sevelora-private-review-20261230-2acc3cdaa6aeea7f")
PLAN_SHA = "16f9fa97e9d8cc27c635fc91b45a4112a70d241c5fa1dbe788f10a4f11679fa1"
FILE_SHA = {"source":"d1b486c3547157da5eddbe44eee2558810e2ea9f87469c0e52b872f39a779e07","activation":"e09daabfbcb356f40ed1e175516b32690023c26009c7455e8844d54228249381"}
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
    need(set(d)=={"schema","sourceDigest","snapshot","products","reviewed"} and d["schema"]==1 and
         d["sourceDigest"]==FILE_SHA["source"] and d["snapshot"]=="2026-12-30T15:00:01.427Z","PLAN_SCHEMA")
    ids=set(d["reviewed"])
    need(len(ids)==len(d["products"])==2 and ids=={p["id"] for p in d["products"]},"PLAN_SCOPE")
    for p in d["products"]:
        need(set(p)=={"id","name","description","brand","sourceCategory","affiliateUrl","image","price","currency","inStock"}
             and p["inStock"] is True and p["currency"]=="EUR" and 0<p["price"]<=20000,"OFFER")
        texts=d["reviewed"][p["id"]]
        need(set(texts)=={"pt-PT",*LANGS} and all(set(t)==set(FIELDS) for t in texts.values()),"LANGUAGES")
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
CIPHER="9c00386e0bc0bc263ca7c336d46fc5747e75d0babdad3401fdbddae8402be308"
SITE=pathlib.Path("/srv/projects/Sexshop")
ORDER=("cache","review","queue","overlay","source")
CHECK=r"""
import {readFileSync} from "node:fs";
import assert from "node:assert/strict";
import {catalogHealth} from "./scripts/check-vivelavita-health.mjs";
import {slots,slotForProduct,approvedCategory} from "./scripts/vivelavita-selection-policy.mjs";
const [src,items]=JSON.parse(readFileSync(0,'utf8'));
assert.deepEqual(catalogHealth(src).missingByCategory,{casais:2});
const occupied=new Set(src.products.map(p=>slotForProduct(p).id));
const free=[...slots.values()].filter(s=>!occupied.has(s.id));
assert.equal(free.length,2);
assert.equal(items.length,2);
const games=items.map((p,i)=>{
  assert.equal(free[i].category,'casais');
  assert.equal(approvedCategory(p.sourceCategory),'casais');
  assert(!slots.has(p.id)&&p.sourceCategory.includes(' > Jogos Eróticos'));
  assert.equal(p.inStock,true);
  return {...p,image:new URL(p.image).href,affiliateUrl:new URL(p.affiliateUrl).href,
    categories:['casais'],subcategories:['jogos-casais'],audiences:[],selectionSlot:free[i].id};
});
const out={...src,products:[...src.products,...games],replacementCount:src.replacementCount+2,
  missingByCategory:{},missingSlots:0,unreviewedProducts:src.sourceProducts-300};
const result=catalogHealth(out);
assert(result.products===300&&result.categories===9&&result.missingSlots===0);
assert.equal(out.products.filter(p=>p.categories[0]==='casais').length,26);
assert.equal(out.products.filter(p=>p.id!==p.selectionSlot).length,out.replacementCount);
process.stdout.write(JSON.stringify(games));
"""
def add_games(source,items):
    games=json.loads(subprocess.run(['/usr/sbin/runuser','-u','ubuntu','--',str(SITE/'runtimes/node26/node'),
        '--input-type=module','-e',CHECK],cwd=SITE,env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'},
        input=encode([source,items]),capture_output=True,check=True,timeout=20).stdout)
    return games

def preview(daily,doc,batch,add=add_games):
    m=daily.m
    source,cache,review,overlay,queue=(doc[k] for k in ("source","cache","review","overlay","queue"))
    need(daily.validated_previous(overlay) and doc["activation"]=={"schema":1,"engine":m.ENGINE,"enabled":True},"ACTIVATION")
    need(len(source["products"])==298 and source["missingByCategory"]=={"casais":2} and source["sourceProducts"]==2000
         and source["replacementCount"]==38 and not queue["records"] and
         cache["sourceCatalogSha256"]==queue["sourceCatalogSha256"]==batch["sourceDigest"],"BASELINE")
    before,rep=m.build(source,cache,review,overlay,require_complete=False)
    need(before==overlay and rep["approved_pairs"]==1192 and rep["pending_pairs"]==0,"BASELINE_COUNTS")
    games=add(source,batch["products"])
    ids={p["id"] for p in games}
    need(len(ids)==len(games)==2 and ids==set(batch["reviewed"]) and not ids.intersection(before["entries"]),"NEW_IDS")
    for orig,p in zip(batch["products"],games,strict=True):
        need(all(p[k]==v for k,v in orig.items()) and p["categories"]==["casais"] and
             p["subcategories"]==["jogos-casais"] and p["inStock"] is True,"COMMERCIAL_DELTA")
    updated=dict(source,products=source["products"]+games,missingByCategory={},missingSlots=0,
                 replacementCount=40,unreviewedProducts=1700)
    saved=sha(encode(updated))
    cache2,jobs,_=m.pilot.make_plan(updated,cache)
    need(not any(j["pid"] not in ids for j in jobs),"STALE_CANDIDATES")
    cache2["sourceCatalogSha256"]=saved
    approvals=list(m.decisions(review).values())
    corr=dict(review.get("sourceCorrections",{}))
    need(not ids.intersection(corr) and not ids.intersection(a["id"] for a in approvals),"REVIEW_CONFLICT")
    for p in games:
        i=p["id"];texts=batch["reviewed"][i]
        need(set(texts)=={"pt-PT",*LANGS},"INCOMPLETE_TRANSLATIONS")
        for l,t in texts.items():
            need(m.accepted(p,t,l) and all(m.guard.number_sequence(p[f])==m.guard.number_sequence(t[f]) for f in FIELDS),"TEXT_GUARD")
        raw=m.guard.source_hash(p)
        corrected=dict(id=i,brand=p["brand"],**texts["pt-PT"])
        fixed=m.guard.source_hash(corrected)
        corr[i]=dict(source=corrected,rawSourceHash=raw,proposedSourceHash=fixed)
        for l in LANGS:
            t=texts[l]
            need(m.accepted(corrected,t,l),"EDITORIAL_GUARD")
            cache2["entries"][i]["translations"][l]={f:dict(sourceHash=m.pilot.digest([p["brand"],p[f]]),text=t[f],status="review_required") for f in FIELDS}
            approvals.append(dict(id=i,language=l,decision="approved",reviewedFields=list(FIELDS),
                 rawSourceHash=raw,sourceHash=fixed,candidateHash=m.pair_hash(t),targetHash=m.pair_hash(t),text=t))
    merged=dict(review,approvals=approvals,sourceCorrections=corr)
    new,report=m.build(updated,cache2,merged,overlay,require_complete=True)
    need(report["approved_pairs"]==1200 and new["reviewRequired"]==[],"PREVIEW_DELTA")
    need(all(new["entries"][i]==v for i,v in before["entries"].items()),"EXISTING_ENTRY_CHANGED")
    for i in ids:
        need(all(new["entries"][i]["translations"][l]==batch["reviewed"][i][l] for l in LANGS),"TEXT_CHANGED")
    q=daily.review_queue(updated,cache2,{**new,"editorialReview":merged})
    q["sourceCatalogSha256"]=saved
    need(not q["records"] and all(q["counts"][l]["approved"]==300 for l in LANGS),"QUEUE_DELTA")
    planned,pending,_=m.pilot.make_plan(updated,cache2)
    repeat,_=m.build(updated,planned,merged,new,require_complete=False)
    need(not pending and repeat==new,"NOT_IDEMPOTENT")
    return dict(review=merged,overlay=new,queue=q,cache=cache2,source=updated)
def write_same(path,data):
    st=path.lstat()
    need(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and stat.S_IMODE(st.st_mode) in (0o600,0o640,0o644),"TARGET_METADATA")
    fd,tmp=tempfile.mkstemp(dir=path.parent,prefix=".approved-batch-")
    try:
        with os.fdopen(fd,"wb") as f:
            os.fchown(f.fileno(),st.st_uid,st.st_gid)
            os.fchmod(f.fileno(),stat.S_IMODE(st.st_mode))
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
    need(len(locs)==len(set(locs))==(1879 if after else 1867),"SITEMAP_COUNT")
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
    batch=open_seal(ROOT,0,CERT,CIPHER,SEALED_INPUT)
    io_=lock.Live();s=io_.observe();lock.plan(s,io_.now(),True);io_.canary(s)
    def guard():
        lock.compare(s,io_.observe(),io_.now(),True)
        need((SITE/"current").readlink()==pathlib.Path("releases/558019d9835b8d2438658516f3bf2d7fc0e1b037/app"),"RELEASE")
        for name in ("check-vivelavita-health.mjs","vivelavita-selection-policy.mjs","vivelavita-selection.json"):
            p=SITE/"scripts"/name
            need(p.resolve()==p and p.is_file() and p.read_bytes()==((SITE/"current").resolve().parent/"ops"/name).read_bytes(),"OPS")
        need(sha((SITE/"scripts/vivelavita-selection-policy.mjs").read_bytes())=="31002ac2410b0a47df9ebfb535f7b90aaa53c762655a287d6bc20be2d5b63eff","POLICY")
        need(0<time.time()-datetime.datetime.fromisoformat(batch["snapshot"].replace("Z","+00:00")).timestamp()<7200,"STALE_SUPPLY")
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
            if k in FILE_SHA:need(sha(before[k])==FILE_SHA[k],"DIGEST_"+k.upper())
        catalog,digest=daily.fresh_catalog(paths["source"])
        need(digest==FILE_SHA["source"],"SOURCE_CHANGED")
        doc={k:json.loads(v) for k,v in before.items()}
        after=preview(daily,doc,batch)
        canary(catalog,doc["overlay"],False)
        def verify(new):canary(after["source"] if new else catalog,after["overlay"] if new else doc["overlay"],new)
        apply(paths,before,{k:encode(v) for k,v in after.items()},ROOT/"pre-publish-couples",verify,guard)
    print("REVIEW_CATALOG_SHA_"+sha(encode(after["source"])),flush=True)
    print("REVIEW_PUBLISHED_2_PRESERVED_298_APPROVED_1200_PENDING_0_SITEMAP_1879",flush=True)
