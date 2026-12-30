"""One exact encrypted recovery archive, never a production import."""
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
    return len(rows)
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
def key(root,owner):
    directory(root.parent,owner)
    need(not os.path.lexists(root),"ARCHIVE_ALREADY_EXISTS")
    root.mkdir(mode=0o700,exist_ok=False)
    directory(root,owner,0o700)
    try:
        p=subprocess.run(["/usr/bin/openssl","req","-newkey","rsa:3072","-nodes","-x509","-sha256","-days","365","-subj","/CN=Sevelora private review recovery 20261230","-keyout",str(root/"recipient.key"),"-out",str(root/"recipient.crt")],capture_output=True,timeout=30,check=True)
        for f in ("recipient.key","recipient.crt"):
            # Only the two newly created archive files; private key never leaves root.
            os.chmod(root/f,0o600,follow_symlinks=False)
            with open(root/f,"rb") as fp: os.fsync(fp.fileno())
            read(root/f,owner,16384)
        sync_directory(root); sync_directory(root.parent)
        cert=read(root/"recipient.crt",owner,16384)
        return cert
    except BaseException:
        for f in ("recipient.key","recipient.crt"):
            (root/f).unlink(missing_ok=True)
        root.rmdir(); sync_directory(root.parent)
        raise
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
def stage(root,owner,cert_sha,cipher_sha,cipher):
    sealed=root/"sealed.cms"
    need(not os.path.lexists(sealed),"ARCHIVE_ALREADY_SEALED")
    n=open_seal(root,owner,cert_sha,cipher_sha,cipher)
    tmp=root/"sealed.part"
    fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb") as f: f.write(cipher); f.flush(); os.fsync(f.fileno())
        # Link is atomic and refuses overwrite. No chmod to old files.
        os.link(tmp,sealed,follow_symlinks=False)
        tmp.unlink(); sync_directory(root)
        need(open_seal(root,owner,cert_sha,cipher_sha,read(sealed,owner,MAX_CIPHER))==n==56,"RECOVERY_READBACK")
    except BaseException:
        tmp.unlink(missing_ok=True)
        # Keep any sealed file in place for cautious inspection; no operational files touched.
        raise
    return n
def main():
    os.umask(0o077)
    need(os.geteuid()==0 and datetime.datetime(2026,12,30,2,9,43,tzinfo=datetime.timezone.utc)<=datetime.datetime.now(datetime.timezone.utc)<datetime.datetime(2026,12,30,3,9,43,tzinfo=datetime.timezone.utc),"ONE_USE_WINDOW")
    if MODE=="key":
        cert=key(ROOT,0)
        print("SEVELORA_ARCHIVE_CERT_SHA="+sha(cert))
        print("SEVELORA_ARCHIVE_PUBLIC_CERT="+base64.b64encode(cert).decode("ascii"))
    elif MODE in ("stage","verify"):
        need(h64(CERT_SHA) and h64(CIPHER_SHA),"ARGUMENTS")
        if MODE=="stage": n=stage(ROOT,0,CERT_SHA,CIPHER_SHA,base64.b64decode(CIPHER_B64,validate=True))
        else: n=open_seal(ROOT,0,CERT_SHA,CIPHER_SHA,read(ROOT/"sealed.cms",0,MAX_CIPHER))
        print("SEVELORA_REVIEW_DURABLE=PASS pairs="+str(n)+" excluded=32 plan_sha="+PLAN_SHA+" cipher_sha="+CIPHER_SHA+" production_authorized=false")
    else: raise Refused("PHASE")
if __name__=="__main__":
    try: main()
    except Refused as e: raise SystemExit("SEVELORA_ARCHIVE_REFUSED="+str(e))
    except BaseException: raise SystemExit("SEVELORA_ARCHIVE_REFUSED=IO_OR_VALIDATION")
