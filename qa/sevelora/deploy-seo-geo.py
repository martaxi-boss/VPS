#!/usr/bin/env python3
"""Sevelora exact application release preserving the installed country proxy and scoped rollback.
Run only from the reviewed protected infrastructure workflow.
"""
import contextlib
import collections
import importlib.util
import io
import pwd
import zipfile
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from urllib.parse import urlsplit

ROOT = Path("/srv/projects/Sexshop")
UNIT = "sexshop.service"
NGINX = ROOT / "infra/sevelora.eu.conf"
GEO = ROOT / ".geoip"
DROP_DIR = Path("/etc/systemd/system/sexshop.service.d")
DROP = DROP_DIR / "40-geo-language.conf"
BASE = "https://sevelora.eu"
QA = "SeveloraMetricsCheck/Release"
SHA = re.compile(r"[0-9a-f]{40}\Z")
SERVICES = ("sexshop.service", "sexshop-vivelavita-sync.timer", "nginx",
            "lowcost-europa.service", "postgresql")
CATEGORIES = ("estimuladores","anal","masturbadores","aneis","casais","bem-estar","massagem","feromonas","lingerie")


def need(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def run(*args, timeout=90, **kwargs):
    p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       check=False, timeout=timeout, **kwargs)
    need(p.returncode == 0, "command_failed_" + Path(args[0]).name)
    return p.stdout


def active():
    for unit in SERVICES:
        run("systemctl", "is-active", "--quiet", unit)
    run("pg_isready", "-q")


def lowcost_identity():
    return (hashlib.sha256(Path("/srv/projects/lowcost-europa/deploy/nginx/lowcost-europa.eu.conf").read_bytes()).hexdigest(),
            run("systemctl","show","lowcost-europa.service","-p","MainPID","--value"))


def direct_listener(port):
    rows = run("ss","-H","-ltn","sport = :"+str(port)).decode().splitlines()
    need(bool(rows) and all(row.split()[3] in ("127.0.0.1:"+str(port), "[::1]:"+str(port))
                            for row in rows), "backend_not_loopback_only")


def atomic_write(path, data, mode=0o644, owner=None):
    need(path.parent.resolve() == path.parent and not path.is_symlink(),
         "unsafe_write_path")
    fd, temp = tempfile.mkstemp(prefix=".sevelora-", dir=path.parent)
    try:
        with os.fdopen(fd,"wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
            if owner:
                os.fchown(stream.fileno(),*owner)
            os.fchmod(stream.fileno(),mode)
        os.replace(temp,path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def atomic_link(path, target):
    need(path.is_symlink(), "current_not_symlink")
    temp = path.with_name("current.next")
    need(not os.path.lexists(temp), "link_collision")
    os.symlink(target,temp)
    try: os.replace(temp,path)
    finally:
        if os.path.lexists(temp):temp.unlink()


class Meta(HTMLParser):
    def __init__(self):
        super().__init__();self.canonical=[];self.alts={};self.meta={};self.lang=None;self.h1=0;self.title="";self.in_title=False
    def handle_starttag(self,tag,attrs):
        a=dict(attrs)
        if tag=="html":self.lang=a.get("lang")
        if tag=="h1":self.h1+=1
        if tag=="title":self.in_title=True
        if tag=="link" and a.get("rel")=="canonical":self.canonical.append(a.get("href"))
        if tag=="link" and a.get("rel")=="alternate" and a.get("hreflang"):
            self.alts[a["hreflang"].lower()]=a.get("href")
        if tag=="meta":self.meta[a.get("name") or a.get("property")]=a.get("content","")
    def handle_endtag(self,tag):
        if tag=="title":self.in_title=False
    def handle_data(self,data):
        if self.in_title:self.title+=data


def norm(url):
    return url.rstrip("/") if url in (BASE,BASE+"/") else url


def fetch(port,path,country="PT",public=False):
    if public:
        result=run("curl","-fsS","--noproxy","*","--max-time","40","--resolve","sevelora.eu:443:127.0.0.1",
                   "-A",QA,"-H","X-Sevelora-Country: "+country,
                   "-H","X-Forwarded-For: 193.136.0.1","-D","-",BASE+path)
        head,body=result.split(b"\r\n\r\n",1)
        headers={}
        for line in head.decode("latin-1").splitlines()[1:]:
            if ":" in line:
                key,value=line.split(":",1);headers[key.lower()]=value.strip()
        return headers,body.decode("utf-8")
    req=urllib.request.Request("http://127.0.0.1:"+str(port)+path,
                              headers={"User-Agent":QA,"X-Sevelora-Country":country})
    with urllib.request.urlopen(req,timeout=30) as response:
        need(response.status==200,"unexpected_http")
        return {k.lower():v for k,v in response.headers.items()},response.read().decode("utf-8")


def document(port,path,country,language,canonical,noindex=False,public=False):
    headers,html=fetch(port,path,country,public)
    a=Meta();a.feed(html)
    if a.lang!=language or headers.get("content-language")!=language:
        safe=lambda v:v if v in ("pt-PT","es","fr","de","en") else "missing_or_other"
        print("LANGUAGE_CHECK_DIAGNOSTIC="+json.dumps({"scope":"tls" if public else "backend","path":path if path=="/" else "localized_or_detail","expected":language,"html":safe(a.lang),"header":safe(headers.get("content-language"))},sort_keys=True),flush=True)
        raise RuntimeError("incorrect_language_"+language)
    need("no-store" in headers.get("cache-control",""),"cache_not_private")
    need(len(a.canonical)==1 and norm(a.canonical[0])==norm(BASE+canonical),"incorrect_canonical")
    need(("noindex" in a.meta.get("robots","").lower())==noindex,"incorrect_indexability")
    need(a.h1==1 and bool(a.meta.get("description")),"missing_metadata")
    return a,html


def validate(port,public=False):
    # The local TLS check must prove incoming country and forwarded IP headers
    # are not trusted. Loopback is unknown and therefore English.
    if public:
        # Nginx reload is graceful: an old worker can briefly accept a request.
        # Require the full new proxy behavior twice, never weaken expected EN.
        for attempt in range(20):
            try:
                document(port,"/","PT","en","/",public=True)
                document(port,"/","DE","en","/",public=True)
                break
            except Exception:
                if attempt==19:raise
                time.sleep(1)
    else:
        for country,language in (("PT","pt-PT"),("ES","es"),("FR","fr"),("DE","de"),
                                 ("GB","en"),("BR","en"),("ZZ","en")):
            document(port,"/",country,language,"/")
    for prefix,language in (("pt","pt-PT"),("es","es"),("fr","fr"),("de","de"),("en","en")):
        path="/"+prefix+"/inicio"
        indexed=prefix in ("pt","es")
        a,_=document(port,path,"DE",language,path if indexed else "/",not indexed,public)
        if indexed:
            need({k:norm(v) for k,v in a.alts.items()}=={"pt-pt":BASE+"/pt/inicio","es-es":BASE+"/es/inicio","x-default":BASE},"incorrect_hreflang")
    _,catalog=document(port,"/pt/catalogo","DE","pt-PT","/pt/catalogo",public=public)
    need('af=WBOCBOLI' in catalog,"affiliate_link_missing")
    _,ind=document(port,"/categoria/vitalidade-sexual","FR","pt-PT","/categoria/vitalidade-sexual",True,public)
    need('"@type":"Offer"' not in ind and 'rel="sponsored nofollow noopener"' not in ind,"independent_offers_detected")
    urls=[e.text for e in ET.fromstring(fetch(port,"/sitemap.xml",public=public)[1]).iter() if e.tag.endswith("loc")]
    alias=[e.text for e in ET.fromstring(fetch(port,"/sitemap-search.xml",public=public)[1]).iter() if e.tag.endswith("loc")]
    need(urls==alias==fetch(port,"/sitemap.txt",public=public)[1].splitlines(),"sitemap_parity")
    products=[u for u in urls if u.startswith(BASE+"/produto/")]
    categories=[u for u in urls if u.startswith(BASE+"/categoria/")]
    need(200<=len(products)<=300 and 1<=len(categories)<=9,"unexpected_live_catalog_count")
    need(len(urls)==len(set(urls))==len(products)+5+len(categories)+2*(len(categories)+2),"sitemap_count")
    for prefix in ("pt","es"):
        expected={BASE+"/"+prefix+"/inicio",BASE+"/"+prefix+"/catalogo"}|{BASE+"/"+prefix+u[len(BASE):] for u in categories}
        need({u for u in urls if u.startswith(BASE+"/"+prefix+"/")}==expected,"locale_sitemap_set")
    _,product=document(port,products[0][len(BASE):],"PT","en" if public else "pt-PT",products[0][len(BASE):],public=public)
    need("af=WBOCBOLI" in product,"product_affiliate_missing")
    need("vitalidade-sexual" not in " ".join(urls),"independent_sitemap_leak")
    print("SEVELORA_LOCALE_VALIDATION=PASS scope="+("tls" if public else "preview")+" urls="+str(len(urls))+" products="+str(len(products)),flush=True)



INTERNATIONAL_LOCALES=(("pt","pt-PT","pt-pt"),("es","es","es-es"),("fr","fr","fr"),("de","de","de"),("en","en","en"))


def international_source_identity():
    """Only fingerprint the existing approved live catalogue and overlay."""
    paths=(ROOT/"data/vivelavita-catalog.json",ROOT/"data/localization/vivelavita-catalog.json.translations.json")
    for path in paths:
        need(path.resolve()==path and path.is_file() and not path.is_symlink() and path.stat().st_size<=32*1024*1024,
             "unsafe_international_source")
    return tuple(hashlib.sha256(path.read_bytes()).hexdigest() for path in paths)


def language_api_snapshot(port,public=False):
    """Reuse the already validated production rendering guard; do not generate or approve translations."""
    data={}
    for prefix,language,code in INTERNATIONAL_LOCALES:
        headers,body=fetch(port,"/api/catalogo?lang="+language,public=public)
        need(headers.get("content-language")==language and "no-store" in headers.get("cache-control",""),"international_api_headers")
        rows=json.loads(body)["products"]
        need(isinstance(rows,list) and 200<=len(rows)<=300 and len({p["id"] for p in rows})==len(rows),"international_api_count")
        need(all(p.get("contentLanguage","pt-PT") in ("pt-PT",language) and
                 all(isinstance(p.get(k),str) and p[k].strip() for k in ("name","description")) for p in rows),"international_api_language")
        data[language]=rows
    source={p["id"]:p for p in data["pt-PT"]}
    for language,rows in data.items():
        need({p["id"] for p in rows}==set(source),"international_api_identity")
        for p in rows:
            expected=source[p["id"]]
            need({k:v for k,v in p.items() if k not in ("name","description","contentLanguage")}==
                 {k:v for k,v in expected.items() if k not in ("name","description","contentLanguage")},"international_api_offer")
    return data


def international_paths(snapshot):
    source=snapshot["pt-PT"]
    ids={p["id"] for p in source}
    cats={slug for p in source for slug in p["categories"]}
    need(200<=len(ids)<=300 and 1<=len(cats)<=9 and cats.issubset(CATEGORIES),"international_catalogue_scope")
    need(all(re.fullmatch(r"[0-9]+(?:-[0-9]+)?",i) for i in ids),"international_product_identity")
    land={"/","/catalogo","/sobre","/afiliacao"}|{"/categoria/"+c for c in cats}
    product={"/produto/"+i for i in ids}
    groups={path:{code:"/"+prefix+("/inicio" if path=="/" else path)
                  for prefix,language,code in INTERNATIONAL_LOCALES}
            for path in land}
    for path in product:
        i=path.rsplit("/",1)[1]
        groups[path]={"pt-pt":"/pt"+path}
        for prefix,language,code in INTERNATIONAL_LOCALES[1:]:
            p=next(p for p in snapshot[language] if p["id"]==i)
            if p.get("contentLanguage","pt-PT")==language:groups[path][code]="/"+prefix+path
    for path,labels in groups.items():labels["x-default"]=path
    urls={norm(BASE+path) for path in land|product|{"/guias"}}
    urls.update(norm(BASE+dest) for labels in groups.values() for dest in labels.values())
    return urls,groups


def validate_international(port,snapshot,public=False):
    need(language_api_snapshot(port,public)==snapshot,"international_translation_or_offer_changed")
    expected,groups=international_paths(snapshot)
    urls=[e.text for e in ET.fromstring(fetch(port,"/sitemap.xml",public=public)[1]).iter() if e.tag.endswith("loc")]
    alias=[e.text for e in ET.fromstring(fetch(port,"/sitemap-search.xml",public=public)[1]).iter() if e.tag.endswith("loc")]
    need(urls==alias==fetch(port,"/sitemap.txt",public=public)[1].splitlines(),"international_sitemap_parity")
    need(len(urls)==len(set(urls))==len(expected) and {norm(u) for u in urls}==expected,"international_sitemap_exact_set")
    by_language={code:language for _,language,code in INTERNATIONAL_LOCALES}
    def check_cluster(path,labels,selected=None):
        expected_alts={code:norm(BASE+dest) for code,dest in labels.items()}
        for code,dest in labels.items():
            if selected is not None and code not in selected:continue
            language=by_language.get(code,"en" if public else "pt-PT")
            a,html=document(port,dest,"PT",language,dest,public=public)
            need({k:norm(v) for k,v in a.alts.items()}==expected_alts,"international_hreflang_group")
            if path.startswith("/produto/"):
                need("af=WBOCBOLI" in html,"international_product_affiliate")
    # Verify all translated editorial routes. Every product URL in the sitemap
    # is independently derived from the exact previous guarded API snapshot.
    for path,labels in groups.items():
        if not path.startswith("/produto/"):check_cluster(path,labels)
    # Check one real approved product per language and an actual fallback when
    # the current feed has one. The subsequent full public audit checks each URL.
    products={p:l for p,l in groups.items() if p.startswith("/produto/")}
    for prefix,language,code in INTERNATIONAL_LOCALES:
        approved=next(((p,l) for p,l in sorted(products.items()) if code in l),None)
        if approved:check_cluster(*approved)
        if code!="pt-pt":
            missing=next(((p,l) for p,l in sorted(products.items()) if code not in l),None)
            if missing:
                path,labels=missing
                a,_=document(port,"/"+prefix+path,"PT",language,"/pt"+path,True,public)
                need(not a.alts,"international_fallback_hreflang")
    for prefix,language,_ in INTERNATIONAL_LOCALES:
        a,_=document(port,"/"+prefix+"/guias","PT",language,"/guias",True,public)
        need(not a.alts,"international_untranslated_guide_hreflang")
    _,ind=document(port,"/categoria/vitalidade-sexual","FR","pt-PT","/categoria/vitalidade-sexual",True,public)
    need('"@type":"Offer"' not in ind and 'rel="sponsored nofollow noopener"' not in ind,"international_independent_offers")
    pairs=sum(len(labels)-2 for path,labels in products.items())
    print("INTERNATIONAL_SEO_LIVE=PASS scope="+("tls" if public else "preview")+" urls="+str(len(urls))+" products="+str(len(products))+" approved_foreign_pairs="+str(pairs),flush=True)


def ready(port):
    for _ in range(45):
        try:
            fetch(port,"/robots.txt")
            return
        except Exception:time.sleep(1)
    raise RuntimeError("service_not_ready")


def stop_preview(process):
    with contextlib.suppress(ProcessLookupError):os.killpg(process.pid,signal.SIGTERM)
    try:process.wait(timeout=15)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(ProcessLookupError):os.killpg(process.pid,signal.SIGKILL)
        process.wait(timeout=10)


def no_consumers(path):
    key=str(path)
    for process in Path("/proc").iterdir():
        if not process.name.isdigit():continue
        files=[process/"cwd",process/"root",process/"exe"]
        with contextlib.suppress(OSError):files.extend((process/"fd").iterdir())
        for entry in files:
            try:ref=os.readlink(entry)
            except OSError:continue
            if ref==key or ref.startswith(key+"/"):return False
    for folder in (ROOT,ROOT/"infra",ROOT/"scripts",ROOT/"releases",ROOT/".incoming"):
        for entry in folder.iterdir():
            if entry.is_symlink():
                resolved=str(entry.resolve())
                if resolved==key or resolved.startswith(key+"/"):return False
    for unit in (UNIT,"sexshop-vivelavita-sync.service","sexshop-vivelavita-sync.timer"):
        refs=run("systemctl","show",unit,"-p","ExecStart","-p","WorkingDirectory","-p","FragmentPath","-p","DropInPaths").decode()
        if key in refs:return False
    mounts=run("findmnt","-rn","-o","TARGET").decode().splitlines()
    return not any(m==key or m.startswith(key+"/") for m in mounts)


def clean_exact(path):
    need(path.is_dir() and not path.is_symlink() and path.resolve()==path and no_consumers(path),"cleanup_path_in_use")
    quarantine=path.with_name(".cleanup-"+path.name)
    need(not os.path.lexists(quarantine),"cleanup_collision")
    os.rename(path,quarantine)
    shutil.rmtree(quarantine)


def geo_identity():
    # The country database, proxy and systemd drop-in are already deployed.
    # Fingerprint them, never recreate or overwrite them in an application release.
    paths=(NGINX,GEO/"countries.conf",DROP)
    for path in paths:
        need(path.is_file() and not path.is_symlink() and path.resolve()==path,"installed_geo_path_missing")
    dumped=run("nginx","-T").decode()
    need("proxy_set_header X-Sevelora-Country $sevelora_country;" in dumped and str(GEO/"countries.conf") in dumped,"installed_geo_proxy_missing")
    need(b"SEVELORA_GEO_LANGUAGE_ENABLED=true" in DROP.read_bytes(),"installed_geo_dropin_missing")
    return tuple(hashlib.sha256(path.read_bytes()).hexdigest() for path in paths)


def geo_environment():
    pid=run("systemctl","show",UNIT,"-p","MainPID","--value").decode().strip()
    need(pid.isdigit() and int(pid)>0,"application_pid_missing")
    flag=b"SEVELORA_GEO_LANGUAGE_ENABLED=true"
    need(flag in run("systemctl","show",UNIT,"-p","Environment","--value").split(),"manager_geo_missing")
    need(flag in (Path("/proc")/pid/"environ").read_bytes().split(b"\0"),"process_geo_missing")


def validate_titles(port,public=False):
    expected=(
        ("/pt/catalogo","pt-PT","Catálogo de artigos íntimos · Sex Shop | Sevelora"),
        ("/es/catalogo","es","Catálogo de juguetes sexuales · Sex Shop | Sevelora"),
        ("/pt/categoria/masturbadores","pt-PT","Masturbadores para homem · Sex Shop | Sevelora"),
        ("/es/categoria/masturbadores","es","Masturbadores masculinos · Sex Shop | Sevelora"))
    titles=set()
    for path,language,title in expected:
        a,_=document(port,path,"DE",language,path,public=public)
        need(a.title.strip()==title and a.meta.get("og:title")==title,"localized_title_mismatch")
        need(title not in titles,"localized_title_duplicate")
        titles.add(title)
    print("LOCALIZED_SEO_TITLES=PASS scope="+("tls" if public else "backend")+" unique="+str(len(titles)),flush=True)



def private_localization_snapshot(manifest):
    """Validate the transferred private package with the exact installed runtime."""
    approval=manifest["localization"]
    need(set(approval)=={"catalog_sha256","candidate_sha256","review_zip_sha256"},"localization_approval_keys")
    need(all(isinstance(v,str) and re.fullmatch(r"[0-9a-f]{64}",v) for v in approval.values()),"localization_approval_hash")
    private=ROOT/".private"
    stage=private/"google-localization-stage"/("eligibility-"+approval["catalog_sha256"])
    runtime=private/"google-localization-runtime"
    package=Path("/home/ubuntu/sevelora_revisao_final_privada_1200.zip")
    digest=lambda b:hashlib.sha256(b).hexdigest()
    def read_exact(path,limit):
        need(path.resolve()==path and path.is_file() and not path.is_symlink() and path.stat().st_size<=limit,"unsafe_localization_input")
        return path.read_bytes()
    need(stage.resolve()==stage and stage.is_dir() and stage.stat().st_uid==0 and not (stage.stat().st_mode&0o077),"unsafe_localization_stage")
    need(runtime.resolve()==runtime and runtime.is_dir() and runtime.stat().st_uid==0 and not (runtime.stat().st_mode&0o022),"unsafe_localization_runtime")
    raw=read_exact(stage/"catalog.json",32*1024*1024)
    cached=read_exact(stage/"candidates.json",32*1024*1024)
    zipped=read_exact(package,2*1024*1024)
    need(digest(raw)==approval["catalog_sha256"] and digest(cached)==approval["candidate_sha256"] and digest(zipped)==approval["review_zip_sha256"],"localization_digest_mismatch")
    with zipfile.ZipFile(io.BytesIO(zipped)) as z:
        need(sorted(z.namelist())==["manifest.json","review.json"] and all(i.file_size<=8*1024*1024 for i in z.infolist()),"unsafe_review_zip")
        m=json.loads(z.read("manifest.json"));review_bytes=z.read("review.json")
    need(m["stage"]==stage.name and m["source_commit"]==manifest["source_pr_head"] and m["production_authorized"] is False
         and m["sourceCatalogSha256"]==approval["catalog_sha256"] and m["candidateCacheSha256"]==approval["candidate_sha256"]
         and m["approved_pairs"]==1200 and m["remaining_pairs"]==0 and digest(review_bytes)==m["reviewSha256"],"review_manifest_mismatch")
    review=json.loads(review_bytes);catalog=json.loads(raw);cache=json.loads(cached)
    need(review["production_authorized"] is False and review["sourceCatalogSha256"]==approval["catalog_sha256"]
         and review["candidateCacheSha256"]==approval["candidate_sha256"],"review_binding_mismatch")
    products=catalog["products"]
    need(len(products)==len({p["id"] for p in products})==300 and len({p["categories"][0] for p in products})==9,"localization_catalog_size")
    need(len(review["approvals"])==len({(r["id"],r["language"]) for r in review["approvals"]})==1200
         and collections.Counter(r["language"] for r in review["approvals"])=={l:300 for l in ("es","en","fr","de")},"review_incomplete")
    expected_runtime={
        "sevelora-google-daily.py":"43f2c4ca895afccfcdc5500ca83475f37783298d",
        "sevelora-google-promote.py":"68cf0a3712e6e7e05759d96294becc85928a9e1f",
        "sevelora-google-pilot.py":"83dce1b8a0dc5ae1402958e363c3923191336731",
        "sevelora-google-review-proposals.py":"ae1951219ff912fb92af55e57c234bab754e9a7a",
        "sevelora-translation-integrity.py":"3b4a8e645f355005fbc13e9e194e3a1374817e52",
        "sevelora_google_core/__init__.py":"aa67cbbaa558632066d57a4cd3d3ba48b60e3838",
        "sevelora_google_core/content_localization.py":"d91675b3c7c37a33d74b4599b94b8dcc0805145d",
        "sevelora_google_core/language_policy.py":"1e5bef1c413543bcc9552cd3d788232775558ae2",
    }
    for name,want in expected_runtime.items():
        p=runtime/name
        need(p.resolve()==p and p.is_file() and p.stat().st_uid==0 and not (p.stat().st_mode&0o022),"unsafe_installed_localization_script")
        data=p.read_bytes()
        need(hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()==want,"installed_runtime_drift")
    sys.path.insert(0,str(runtime));sys.dont_write_bytecode=True
    spec=importlib.util.spec_from_file_location("sevelora_release_daily",runtime/"sevelora-google-daily.py")
    daily=importlib.util.module_from_spec(spec);spec.loader.exec_module(daily)
    review={**review,"production_authorized":True}
    overlay,report=daily.m.build(catalog,cache,review,require_complete=True)
    need(report["products"]==300 and report["approved_pairs"]==1200 and report["pending_pairs"]==0,"installed_runtime_rejected_review")
    _,jobs,_=daily.m.pilot.make_plan(catalog,cache)
    need(not jobs,"unexpected_translation_requests")
    print("LOCALIZATION_RELEASE_INPUTS=PASS products=300 approved_pairs=1200",flush=True)
    return raw,cache,review,overlay,daily


def validate_localized_api(port,catalog,overlay,public=False):
    """Check all 1,200 translations and all commercial data against the review."""
    originals={p["id"]:p for p in catalog["products"]}
    need(len(originals)==300,"localized_api_source_count")
    for lang in ("pt-PT","es","en","fr","de"):
        headers,body=fetch(port,"/api/catalogo?lang="+lang,public=public)
        need(headers.get("content-language")==lang and "no-store" in headers.get("cache-control",""),"localized_api_headers")
        result=json.loads(body);rows=result["products"]
        need(len(rows)==300 and {p["id"] for p in rows}==set(originals),"localized_api_identity")
        for p in rows:
            src=originals[p["id"]];entry=overlay["entries"][p["id"]]
            expected=entry.get("editorialSource",src) if lang=="pt-PT" else entry["translations"][lang]
            need(all(p.get(k)==expected[k] for k in ("name","description")),"localized_api_text")
            need(all(p.get(k)==v for k,v in src.items() if k not in ("name","description","contentLanguage")),"localized_api_offer")
            need(p.get("contentLanguage","pt-PT")==lang,"localized_api_fallback")
    print("LOCALIZATION_REAL_API=PASS scope="+("tls" if public else "preview")+" products=300 translated_pairs=1200",flush=True)


def json_bytes(data):
    return json.dumps(data,ensure_ascii=False,separators=(",",":")).encode("utf-8")


class LocalizationTransaction:
    """Snapshot and change only the affected files, preserving the existing timers."""
    def __init__(self,manifest,stage):
        self.raw,self.cache,self.review,self.overlay,self.daily=private_localization_snapshot(manifest)
        self.catalog=json.loads(self.raw)
        user=pwd.getpwnam("ubuntu");self.owner=(user.pw_uid,user.pw_gid)
        self.stage=stage;self.private=ROOT/".private/google-localization"
        self.catalog_path=ROOT/"data/vivelavita-catalog.json"
        self.directory=ROOT/"data/localization"
        self.output=self.directory/(self.catalog_path.name+".translations.json")
        self.dropdir=Path("/etc/systemd/system/sexshop-google-localization.service.d")
        self.drop=self.dropdir/"50-approved-overlay.conf"
        self.retry="sexshop-google-localization-retry.timer"
        self.service="sexshop-google-localization.service"
        self.saved={};self.created_dirs=[];self.paused=False;self.changed=False
        self.ops=("sync-vivelavita.mjs","check-vivelavita-health.mjs","vivelavita-selection-policy.mjs")
    def preview(self):
        path=self.stage/"candidate-catalog.json"
        atomic_write(path,self.raw,0o600,self.owner)
        directory=self.stage/"localization"
        need(not os.path.lexists(directory),"preview_overlay_exists")
        directory.mkdir(mode=0o700);os.chown(directory,*self.owner)
        atomic_write(directory/(path.name+".translations.json"),json_bytes(self.overlay),0o600,self.owner)
        return path
    def pause(self):
        run("systemctl","is-active","--quiet",self.retry)
        self.paused=True
        run("systemctl","stop",self.retry)
        deadline=time.monotonic()+120
        while run("systemctl","show",self.service,"-p","ActiveState","--value").strip() not in (b"inactive",b"failed"):
            need(time.monotonic()<deadline,"localization_worker_busy")
            time.sleep(1)
    def remember(self,path,required=True):
        if not os.path.lexists(path):
            need(not required,"localization_baseline_missing")
            self.saved[path]=None;return
        need(path.resolve()==path and path.is_file() and not path.is_symlink(),"unsafe_localization_baseline")
        st=path.stat()
        self.saved[path]=(path.read_bytes(),stat.S_IMODE(st.st_mode),(st.st_uid,st.st_gid))
    def mkdir(self,path,mode,owner):
        if path.exists():
            need(path.resolve()==path and path.is_dir() and not path.is_symlink(),"unsafe_localization_directory")
            return
        need(not os.path.lexists(path) and path.parent.resolve()==path.parent,"unsafe_localization_directory")
        path.mkdir(mode=mode);self.created_dirs.append(path);os.chown(path,*owner)
    def install(self,new_ops,old):
        need(self.paused,"localization_not_paused")
        need(self.private.resolve()==self.private and self.private.is_dir() and not (self.private.stat().st_mode&0o077),"unsafe_private_working_directory")
        for path in (self.catalog_path,*(ROOT/"scripts"/n for n in self.ops),self.private/"candidates.json",self.private/"activation.json",self.private/"review-queue.json"):
            self.remember(path)
        lock=self.output.with_name(self.output.name+".lock")
        for path in (self.private/"review.json",self.output,self.drop,lock):
            self.remember(path,False)
        need(self.saved[self.output] is None and self.saved[self.drop] is None,"localization_already_public")
        activation=json.loads(self.saved[self.private/"activation.json"][0])
        need(activation=={"schema":1,"engine":self.daily.m.ENGINE,"enabled":True,"mode":"candidate_only"},"candidate_only_baseline_changed")
        backup=ROOT/".private/google-localization-stage"/("rollback-"+old+"-"+self.stage.name)
        need(not os.path.lexists(backup),"localization_rollback_snapshot_exists")
        backup.mkdir(mode=0o700)
        index=[]
        for i,(path,saved) in enumerate(self.saved.items()):
            row={"path":str(path),"present":saved is not None}
            if saved is not None:
                data,mode,owner=saved
                name="file-"+str(i);atomic_write(backup/name,data,0o600,(0,0))
                row.update({"file":name,"mode":mode,"owner":list(owner),"sha256":hashlib.sha256(data).hexdigest()})
            index.append(row)
        atomic_write(backup/"manifest.json",json_bytes(index),0o600,(0,0))
        self.changed=True
        self.mkdir(self.directory,0o700,self.owner)
        need(self.directory.stat().st_uid==self.owner[0] and not (self.directory.stat().st_mode&0o077),"overlay_directory_permissions")
        self.mkdir(self.dropdir,0o755,(0,0))
        for name in self.ops:
            path=ROOT/"scripts"/name
            atomic_write(path,(new_ops/name).read_bytes(),*self.saved[path][1:])
        atomic_write(self.catalog_path,self.raw,*self.saved[self.catalog_path][1:])
        atomic_write(self.private/"candidates.json",json_bytes(self.cache),0o600,self.owner)
        atomic_write(self.private/"review.json",json_bytes(self.review),0o600,self.owner)
        atomic_write(self.output,json_bytes(self.overlay),0o600,self.owner)
        atomic_write(self.drop,("[Service]\nReadWritePaths="+str(self.directory)+"\n").encode(),0o644,(0,0))
        atomic_write(self.private/"activation.json",json_bytes({"schema":1,"engine":self.daily.m.ENGINE,"enabled":True}),0o600,self.owner)
        run("systemctl","daemon-reload")
        need(str(self.directory).encode() in run("systemctl","show",self.service,"-p","ReadWritePaths","--value"),"overlay_write_scope_missing")
        run("systemctl","start",self.service,timeout=125)
        live=json.loads(self.output.read_bytes());queue=json.loads((self.private/"review-queue.json").read_bytes())
        need(live==self.overlay and not queue["records"],"initial_incremental_review_not_empty")
        need(all(queue["counts"][l]["approved"]==300 for l in ("es","en","fr","de")),"initial_incremental_coverage")
        print("LOCALIZATION_INITIAL_INCREMENTAL=PASS approved_pairs=1200 pending_pairs=0",flush=True)
    def resume(self):
        if self.paused:
            run("systemctl","start",self.retry);self.paused=False
    def rollback(self):
        if self.changed:
            if not self.paused:self.pause()
            run("systemctl","stop",self.service,timeout=125)
            for path,saved in reversed(list(self.saved.items())):
                if saved is None:
                    if os.path.lexists(path):
                        need(path.resolve()==path and path.is_file() and not path.is_symlink(),"unsafe_localization_rollback")
                        path.unlink()
                else:atomic_write(path,*saved)
            for path in reversed(self.created_dirs):path.rmdir()
            run("systemctl","daemon-reload")
            self.changed=False
        self.resume()


def deploy(stage,preview_only=False):
    need(ROOT.resolve()==ROOT and stage.parent==ROOT/".incoming" and stage.resolve()==stage,"unsafe_project_stage")
    manifest=json.loads((stage/"manifest.json").read_text())
    need(manifest.get("schema")==2 and manifest.get("geo_mode")=="preserve","invalid_release_mode")
    target,old,retired=(manifest[k] for k in ("source_commit","previous_active","previous_rollback"))
    need(all(SHA.fullmatch(x) for x in (target,old,retired)) and len({target,old,retired})==3,"invalid_revision")
    need({p.name for p in stage.iterdir()}=={"release.tgz","release.sha256","manifest.json"},"unexpected_stage")
    need(all(p.is_file() and not p.is_symlink() for p in stage.iterdir()),"unsafe_stage_files")
    localization="localization" in manifest
    international=manifest.get("international_seo") is True
    need(not international or not localization,"international_must_not_reinstall_localization")
    need(not preview_only or localization or international,"preview_requires_approved_mode")
    selection_only=manifest.get("paths")==["scripts/vivelavita-selection.json"]
    daily_ops=manifest.get("paths")==["BOOTSTRAP.md","docs/vivelavita-migration.md","infra/sexshop-vivelavita-sync.timer","scripts/check-vivelavita-health.mjs","scripts/sync-vivelavita.mjs","scripts/vivelavita-catalog-test.mjs","scripts/vivelavita-selection-policy.mjs"]
    need(not (localization or international) or not (selection_only or daily_ops),"mixed_release_modes")
    daily_names=("sync-vivelavita.mjs","check-vivelavita-health.mjs","vivelavita-selection-policy.mjs")
    timer_path=Path("/etc/systemd/system/sexshop-vivelavita-sync.timer")
    selection_path=ROOT/"scripts/vivelavita-selection.json"
    catalog_path=ROOT/"data/vivelavita-catalog.json"
    sync_timer="sexshop-vivelavita-sync.timer"
    sync_service="sexshop-vivelavita-sync.service"
    release=ROOT/"releases"/target
    previous=ROOT/"infra/previous-release.txt"
    lock=ROOT/"infra/.supplier-alignment.lock"
    with lock.open("a") as handle:
        fcntl.flock(handle,fcntl.LOCK_EX|fcntl.LOCK_NB)
        active();lowcost=lowcost_identity();direct_listener(3418)
        geo=geo_identity();geo_environment()
        need(not run("ss","-H","-ltn","sport = :3419").strip(),"preview_port_in_use")
        need((ROOT/"releases").resolve()==ROOT/"releases" and not (ROOT/"releases").is_symlink(),"unsafe_releases_root")
        need(run("runuser","-u","ubuntu","--","git","ls-remote","--exit-code","https://github.com/martaxi-boss/Sexshop.git","refs/heads/main").decode().split()[0]==target,"source_main_moved")
        need((ROOT/"current").is_symlink() and previous.is_file() and not previous.is_symlink(),"unsafe_release_pointer")
        need(os.readlink(ROOT/"current")=="releases/"+old+"/app" and previous.read_text().strip()=="releases/"+retired+"/app","baseline_mismatch")
        need({p.name for p in (ROOT/"releases").iterdir()}=={old,retired},"unexpected_releases")
        need(all(p.is_dir() and not p.is_symlink() for p in (ROOT/"releases").iterdir()),"unsafe_existing_release")
        need((ROOT/".private/vivelavita-feed-url").is_file() and (ROOT/"data/vivelavita-catalog.json").is_file(),"supplier_state_missing")
        need(not os.path.lexists(release),"target_release_exists")
        need(hashlib.file_digest((stage/"release.tgz").open("rb"),"sha256").hexdigest()==(stage/"release.sha256").read_text().split()[0],"transfer_checksum")
        run("nginx","-t")
        # Confirm the existing deployment and proxy are healthy before touching it.
        validate(3418);validate(3418,public=True)
        identity=international_source_identity() if international else None
        snapshot=language_api_snapshot(3418) if international else None
        if international:need(international_source_identity()==identity,"international_source_changed_during_baseline")
        old_previous=previous.read_bytes();old_prev_stat=previous.stat()
        made_release=False;switched=False;process=None
        selection_changed=False;catalog_changed=False;timer_paused=False
        changed_ops=[];created_ops=[]
        loc=LocalizationTransaction(manifest,stage) if localization else None
        saved={}
        def save_state(path):
            need(path.is_file() and not path.is_symlink() and path.resolve()==path,"unsafe_supplier_file")
            st=path.stat()
            saved[path]=(path.read_bytes(),stat.S_IMODE(st.st_mode),(st.st_uid,st.st_gid))
        def restore(path):
            atomic_write(path,*saved[path])
        if selection_only:
            save_state(selection_path);save_state(catalog_path)
        if daily_ops:
            save_state(catalog_path);save_state(timer_path)
            need(run("systemctl","show",sync_timer,"-p","FragmentPath","--value").decode().strip()==str(timer_path),"unexpected_timer_fragment")
            need(b"OnCalendar=*-*-* 08:40:00 Europe/Madrid" in saved[timer_path][0],"timer_baseline_changed")
            for name in daily_names[:2]:save_state(ROOT/"scripts"/name)
            policy_path=ROOT/"scripts"/daily_names[2]
            need(not os.path.lexists(policy_path),"policy_already_present")
        def pause_daily():
            nonlocal timer_paused
            run("systemctl","stop",sync_timer);timer_paused=True
            deadline=time.monotonic()+125
            while run("systemctl","show",sync_service,"-p","ActiveState","--value").strip() not in (b"inactive",b"failed"):
                need(time.monotonic()<deadline,"sync_did_not_finish")
                time.sleep(1)
        node=str(ROOT/"runtimes/node26/node")
        try:
            release.mkdir(mode=0o755)
            made_release=True
            run("tar","--no-same-owner","-xzf",str(stage/"release.tgz"),"-C",str(release),timeout=120)
            run("chown","-R","ubuntu:ubuntu",str(release),timeout=120)
            old_ops=ROOT/"releases"/old/"ops"
            new_ops=release/"ops"
            existing=("sync-vivelavita.mjs","parse-csv.mjs","vivelavita-selection.json","check-vivelavita-health.mjs")
            for name in existing:
                before=(old_ops/name).read_bytes()
                need((ROOT/"scripts"/name).read_bytes()==before,"supplier_runtime_drift")
                if not(selection_only and name=="vivelavita-selection.json") and not((daily_ops or localization) and name in daily_names[:2]):
                    need((new_ops/name).read_bytes()==before,"supplier_script_changed")
            if (old_ops/daily_names[2]).is_file():
                need((ROOT/"scripts"/daily_names[2]).read_bytes()==(old_ops/daily_names[2]).read_bytes(),"supplier_policy_drift")
                if not localization:need((old_ops/daily_names[2]).read_bytes()==(new_ops/daily_names[2]).read_bytes(),"supplier_policy_changed")
                need(timer_path.read_bytes()==(old_ops/sync_timer).read_bytes()==(new_ops/sync_timer).read_bytes(),"supplier_timer_changed")
            elif not daily_ops:
                need(not (new_ops/daily_names[2]).exists(),"unexpected_new_policy")
            run(node,str(ROOT/"scripts/check-vivelavita-health.mjs"))
            preview_catalog=catalog_path
            if selection_only:
                from collections import Counter
                new_bytes=(release/"ops/vivelavita-selection.json").read_bytes()
                old_rows=json.loads(saved[selection_path][0]);new_rows=json.loads(new_bytes)
                old_ids={r["id"]:r for r in old_rows};new_ids={r["id"]:r for r in new_rows}
                removed=set(old_ids)-set(new_ids);added=set(new_ids)-set(old_ids)
                need(len(old_rows)==len(new_rows)==len(old_ids)==len(new_ids)==300,"selection_count")
                need(len(removed)==len(added)==3 and all(old_ids[i]==new_ids[i] for i in set(old_ids)&set(new_ids)),"selection_not_exact_three")
                need(Counter(r["category"] for r in old_rows)==Counter(r["category"] for r in new_rows),"selection_category_changed")
                need(Counter(old_ids[i]["category"] for i in removed)==Counter(new_ids[i]["category"] for i in added),"replacement_category_changed")
                old_catalog=json.loads(saved[catalog_path][0])
                need(set(p["id"] for p in old_catalog["products"])==set(old_ids)-removed,"catalog_baseline_moved")
                preview_catalog=stage/"candidate-catalog.json"
                env="VIVELAVITA_CATALOG_PATH="+str(preview_catalog)
                run("runuser","-u","ubuntu","--","env",env,node,str(release/"ops/sync-vivelavita.mjs"),timeout=125)
                run("runuser","-u","ubuntu","--","env",env,node,str(release/"ops/check-vivelavita-health.mjs"))
                candidate=json.loads(preview_catalog.read_bytes())
                need(len(candidate["products"])==300 and {p["id"] for p in candidate["products"]}==set(new_ids),"candidate_catalog_not_complete")
                need(Counter(p["categories"][0] for p in candidate["products"])==Counter(r["category"] for r in new_rows),"candidate_category_mismatch")
                print("SEVELORA_PT_CANDIDATE=PASS products=300 replacements=3 categories=9",flush=True)
            if daily_ops:
                from collections import Counter
                timer_bytes=(new_ops/sync_timer).read_bytes()
                need(timer_bytes.splitlines().count(b"OnCalendar=*-*-* 00:00:00 Europe/Lisbon")==1 and sum(x.startswith(b"OnCalendar=") for x in timer_bytes.splitlines())==1 and b"Persistent=true" in timer_bytes.splitlines(),"unexpected_new_schedule")
                run("systemd-analyze","calendar","*-*-* 00:00:00 Europe/Lisbon")
                preview_catalog=stage/"candidate-catalog.json"
                atomic_write(preview_catalog,*saved[catalog_path])
                env="VIVELAVITA_CATALOG_PATH="+str(preview_catalog)
                run("runuser","-u","ubuntu","--","env",env,node,str(new_ops/"sync-vivelavita.mjs"),timeout=125)
                run("runuser","-u","ubuntu","--","env",env,node,str(new_ops/"check-vivelavita-health.mjs"))
                candidate=json.loads(preview_catalog.read_bytes())
                quotas=Counter(r["category"] for r in json.loads(selection_path.read_bytes()))
                need(len(candidate["products"])==300 and candidate["missingSlots"]==0 and Counter(p["categories"][0] for p in candidate["products"])==quotas,"daily_candidate_incomplete")
                need(all(p.get("selectionSlot") and p.get("sourceCategory") for p in candidate["products"]),"daily_candidate_metadata_missing")
                print("SEVELORA_DAILY_CANDIDATE=PASS products=300 categories=9",flush=True)
            if loc:
                preview_catalog=loc.preview()
                run("runuser","-u","ubuntu","--","env","VIVELAVITA_CATALOG_PATH="+str(preview_catalog),node,str(new_ops/"check-vivelavita-health.mjs"))
                need(collections.Counter(p["categories"][0] for p in loc.catalog["products"])==collections.Counter(r["category"] for r in json.loads(selection_path.read_bytes())),"localized_category_quotas")
            process=subprocess.Popen(["runuser","-u","ubuntu","--","env","PORT=3419","HOSTNAME=127.0.0.1","NODE_ENV=production","NEXT_PUBLIC_LAUNCH=true","SEVELORA_GEO_LANGUAGE_ENABLED=true","VIVELAVITA_CATALOG_PATH="+str(preview_catalog),node,str(release/"app/apps/ecommerce-shop-demo/server.js")],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
            ready(3419);direct_listener(3419)
            if international:
                validate_international(3419,snapshot)
                need(international_source_identity()==identity,"international_source_changed_during_preview")
            else:validate(3419)
            validate_titles(3419)
            if loc:validate_localized_api(3419,loc.catalog,loc.overlay)
            stop_preview(process);process=None
            if preview_only:
                clean_exact(release);made_release=False
                clean_exact(stage)
                need(os.readlink(ROOT/"current")=="releases/"+old+"/app" and previous.read_bytes()==old_previous,"preview_changed_release")
                active()
                need(geo_identity()==geo and lowcost_identity()==lowcost,"preview_environment_changed")
                if international:
                    need(international_source_identity()==identity,"international_source_changed_before_preview_close")
                    print("INTERNATIONAL_SEO_PREVIEW=PASS no_public_writes",flush=True)
                else:print("LOCALIZATION_RELEASE_PREVIEW=PASS no_public_writes",flush=True)
                return
            if selection_only:
                run("systemctl","stop",sync_timer);timer_paused=True
                need(run("systemctl","show",sync_service,"-p","ActiveState","--value").strip()==b"inactive","sync_in_progress")
                need(selection_path.read_bytes()==saved[selection_path][0] and catalog_path.read_bytes()==saved[catalog_path][0],"catalog_changed_during_preview")
                selection_changed=True;atomic_write(selection_path,new_bytes,*saved[selection_path][1:])
                catalog_changed=True;atomic_write(catalog_path,preview_catalog.read_bytes(),*saved[catalog_path][1:])
                run(node,str(ROOT/"scripts/check-vivelavita-health.mjs"))
                run("systemctl","start",sync_timer);timer_paused=False
            if daily_ops:
                pause_daily()
                need(all(p.read_bytes()==snapshot[0] for p,snapshot in saved.items()),"daily_baseline_moved")
                for name in daily_names[:2]:
                    path=ROOT/"scripts"/name
                    changed_ops.append(path)
                    atomic_write(path,(new_ops/name).read_bytes(),*saved[path][1:])
                created_ops.append(policy_path)
                atomic_write(policy_path,(new_ops/daily_names[2]).read_bytes(),*saved[ROOT/"scripts"/daily_names[0]][1:])
                changed_ops.append(timer_path)
                atomic_write(timer_path,timer_bytes,*saved[timer_path][1:])
                run("systemctl","daemon-reload")
                catalog_changed=True
                atomic_write(catalog_path,preview_catalog.read_bytes(),*saved[catalog_path][1:])
                run(node,str(ROOT/"scripts/check-vivelavita-health.mjs"))
            if loc:
                pause_daily();loc.pause();loc.install(new_ops,old)
            if international:need(international_source_identity()==identity,"international_source_changed_before_switch")
            atomic_link(ROOT/"current","releases/"+target+"/app");switched=True
            run("systemctl","restart",UNIT);ready(3418);direct_listener(3418)
            geo_environment()
            if international:
                validate_international(3418,snapshot)
                validate_international(3418,snapshot,public=True)
                need(international_source_identity()==identity,"international_source_changed_during_publish")
            else:
                validate(3418);validate(3418,public=True)
            validate_titles(3418);validate_titles(3418,public=True)
            if loc:
                validate_localized_api(3418,loc.catalog,loc.overlay,public=True)
                need(all((ROOT/"scripts"/n).read_bytes()==(new_ops/n).read_bytes() for n in loc.ops),"localized_runtime_readback")
                loc.resume();run("systemctl","start",sync_timer);timer_paused=False
            if daily_ops:
                from zoneinfo import ZoneInfo
                from datetime import datetime
                need(all((ROOT/"scripts"/name).read_bytes()==(new_ops/name).read_bytes() for name in daily_names),"daily_runtime_readback")
                need(timer_path.read_bytes()==(new_ops/sync_timer).read_bytes(),"daily_timer_readback")
                need(json.loads(catalog_path.read_bytes())==candidate,"daily_catalog_readback")
                run("systemctl","start",sync_timer);timer_paused=False
                calendar=run("systemctl","show",sync_timer,"-p","TimersCalendar","--value").decode().strip()
                next_time=run("systemctl","show",sync_timer,"-p","NextElapseUSecRealtime","--value").decode().strip()
                need("00:00:00 Europe/Lisbon" in calendar and bool(next_time),"daily_schedule_not_loaded")
                epoch=int(run("date","-d",next_time,"+%s").strip())
                local=datetime.fromtimestamp(epoch,ZoneInfo("Europe/Lisbon"))
                need((local.hour,local.minute,local.second)==(0,0,0) and epoch>time.time(),"daily_next_not_midnight")
                print("SEVELORA_MIDNIGHT_TIMER=PASS next="+local.isoformat(),flush=True)
                print("SEVELORA_DAILY_REPLACEMENT_LIVE=PASS products=300 categories=9",flush=True)
            active()
            need(geo_identity()==geo,"geo_configuration_changed")
            need(lowcost_identity()==lowcost,"other_project_changed")
            run(node,str(ROOT/"scripts/check-vivelavita-health.mjs"))
            if selection_only:
                need(selection_path.read_bytes()==(release/"ops/vivelavita-selection.json").read_bytes(),"selection_readback")
                live=json.loads(catalog_path.read_bytes())
                need(len(live["products"])==300 and {p["id"] for p in live["products"]}==set(new_ids),"catalog_readback")
                urls=[e.text for e in ET.fromstring(fetch(3418,"/sitemap.xml",public=True)[1]).iter() if e.tag.endswith("loc")]
                need(sum(u.startswith(BASE+"/produto/") for u in urls)==300,"public_catalog_not_300")
                print("SEVELORA_PT_REPLACEMENT_LIVE=PASS products=300 categories=9",flush=True)
            if international:
                need(international_source_identity()==identity,"international_source_changed_before_commit")
                run("systemctl","is-active","--quiet","sexshop-google-localization-retry.timer")
                print("INTERNATIONAL_TRANSLATIONS_PRESERVED=PASS catalogue_and_overlay_unchanged",flush=True)
            atomic_write(previous,("releases/"+old+"/app\n").encode(),stat.S_IMODE(old_prev_stat.st_mode),(old_prev_stat.st_uid,old_prev_stat.st_gid))
        except BaseException:
            if process:stop_preview(process)
            if loc:
                if loc.changed and not timer_paused:pause_daily()
                loc.rollback()
            if daily_ops and (changed_ops or created_ops or catalog_changed):
                if not timer_paused:pause_daily()
                for path in reversed(changed_ops):restore(path)
                for path in reversed(created_ops):
                    if path.is_file() and not path.is_symlink():path.unlink()
                if catalog_changed:restore(catalog_path);catalog_changed=False
                run("systemctl","daemon-reload")
            if selection_changed or catalog_changed:
                if not timer_paused:
                    run("systemctl","stop",sync_timer);timer_paused=True
                need(run("systemctl","show",sync_service,"-p","ActiveState","--value").strip()==b"inactive","sync_in_progress_during_rollback")
                if selection_changed:restore(selection_path)
                if catalog_changed:restore(catalog_path)
            if timer_paused:
                run("systemctl","start",sync_timer);timer_paused=False
            if switched:
                atomic_link(ROOT/"current","releases/"+old+"/app")
                run("systemctl","restart",UNIT);ready(3418);direct_listener(3418)
            if previous.read_bytes()!=old_previous:
                atomic_write(previous,old_previous,stat.S_IMODE(old_prev_stat.st_mode),(old_prev_stat.st_uid,old_prev_stat.st_gid))
            geo_environment();validate(3418,public=True);active()
            need(geo_identity()==geo and lowcost_identity()==lowcost,"rollback_environment_changed")
            if made_release and no_consumers(release):clean_exact(release)
            print("SEVELORA_DEPLOY_ROLLBACK=RESTORED",flush=True)
            raise
        # The previous active release stays as rollback; retire only the exact
        # older inactive release, after consumer and mount checks.
        need(os.readlink(ROOT/"current")=="releases/"+target+"/app" and previous.read_text().strip()=="releases/"+old+"/app","release_readback")
        clean_exact(ROOT/"releases"/retired)
        clean_exact(stage)
        need({p.name for p in (ROOT/"releases").iterdir()}=={old,target},"release_inventory")
        need({p.name for p in (ROOT/".incoming").iterdir()}=={"metrics"},"staging_inventory")
        active();need(geo_identity()==geo and lowcost_identity()==lowcost,"other_project_or_geo_changed")
        print("SEVELORA_ACTIVE_COMMIT="+target,flush=True)
        print("SEVELORA_ROLLBACK_RELEASE=releases/"+old+"/app",flush=True)
        print("SEVELORA_GEO_PRESERVED=PASS original proxy, country table and drop-in unchanged",flush=True)
        print("FINAL_RELEASE_HYGIENE=PASS releases=2 staging=metrics_only",flush=True)
        print("ALIGNMENT_DEPLOY=PASS",flush=True)


if __name__=="__main__":
    need(os.geteuid()==0 and len(sys.argv) in (2,3) and re.fullmatch(r"[0-9]+",sys.argv[1]) and (len(sys.argv)==2 or sys.argv[2]=="--preview"),"invalid_entrypoint")
    stage=ROOT/".incoming"/("seo-geo-"+sys.argv[1])
    try:
        deploy(stage,preview_only=len(sys.argv)==3)
    except BaseException:
        # Never leave transfer files after a safely rejected release. Preserve
        # unexpected paths for investigation rather than recursively guessing.
        if stage.is_dir() and stage.resolve()==stage:
            allowed={"release.tgz","release.sha256","manifest.json","candidate-catalog.json","localization"}
            def safe_entry(p):
                if p.is_symlink():return False
                if p.name!="localization":return p.is_file()
                return p.is_dir() and {x.name for x in p.iterdir()}<={"candidate-catalog.json.translations.json"} and all(x.is_file() and not x.is_symlink() for x in p.iterdir())
            if {p.name for p in stage.iterdir()}<=allowed and all(safe_entry(p) for p in stage.iterdir()) and no_consumers(stage):
                clean_exact(stage)
                print("REJECTED_RELEASE_STAGING_CLEANED=PASS",flush=True)
        raise
