#!/usr/bin/env python3
"""Sevelora exact application release preserving the installed country proxy and scoped rollback.
Run only from the reviewed protected infrastructure workflow.
"""
import contextlib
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


APPROVAL_FIELDS={"schema","geo_mode","source_repository","source_commit","source_pr_head",
                 "previous_active","previous_rollback","source_pr","source_ci_run",
                 "browser_ci_run","benchmark_ci_run","paths","international_seo"}


# A separate immutable receipt covers ONLY removal of the two inert
# provisioning artifacts. No supplier, timer or application runtime path
# qualifies. The release workflow checks Git object IDs and deletion status.
RETIRED_PROVISIONING={
    "infra/vivelavita-feed-url.encrypted.json":"25ce79c4ada27ce119cfd32e3cc55a672c631584",
    "scripts/install-vivelavita-secret.mjs":"fde7b59a3da0939a5d64a1be1584324611f388ae",
}
RETIREMENT_MANIFEST_SHA256="4fc6250415ee6cbc1b883565dd9a0a641f43e1f41d101f6a2d867a2680e2c411"

def retirement_proof(manifest):
    if not set(manifest["paths"]).intersection(RETIRED_PROVISIONING):
        return {}
    raw=json.dumps(manifest,sort_keys=True,separators=(",",":")).encode()
    need(set(RETIRED_PROVISIONING).issubset(manifest["paths"])
         and hashlib.sha256(raw).hexdigest()==RETIREMENT_MANIFEST_SHA256,
         "unapproved_provisioning_change")
    return RETIRED_PROVISIONING


def validate_provisioning_delta(manifest,source):
    proof=retirement_proof(manifest)
    def git(*args):
        return subprocess.check_output(["git","-C",str(source),*args],text=True).splitlines()
    base,target=manifest["previous_active"],manifest["source_commit"]
    need(not git("ls-tree","-r",target,"--",*RETIRED_PROVISIONING),"retired_provisioning_reintroduced")
    if proof:
        for name,oid in proof.items():
            need(git("ls-tree",base,"--",name)==["100644 blob "+oid+"\t"+name],
                 "unrecognized_provisioning_source")
        changed=git("diff","--no-renames","--name-status",base,target,"--","infra/","scripts/install-vivelavita-secret.mjs")
        need(sorted(changed)==sorted("D\t"+n for n in proof),"unsafe_provisioning_delta")
        print("EXACT_RETIRED_PROVISIONING=PASS")


def validate_release_manifest(manifest,allow_historical=False):
    """Schema 3 authorizes only a new application release over international production.
    Schema 2 may be inspected as unchanged historical evidence, never deployed.
    """
    need(isinstance(manifest,dict) and set(manifest)==APPROVAL_FIELDS,"invalid_release_fields")
    need(type(manifest["schema"]) is int and
         (manifest["schema"]==3 or (allow_historical and manifest["schema"]==2)),
         "historical_approval_not_deployable")
    need(manifest["geo_mode"]=="preserve" and manifest["international_seo"] is True
         and manifest["source_repository"]=="martaxi-boss/Sexshop","invalid_release_mode")
    revisions=("source_commit","source_pr_head","previous_active","previous_rollback")
    need(all(isinstance(manifest[k],str) and SHA.fullmatch(manifest[k]) for k in revisions),
         "invalid_revision")
    need(len({manifest[k] for k in revisions})==4,"repeated_revision")
    need(all(type(manifest[k]) is int and manifest[k]>0 for k in
             ("source_pr","source_ci_run","browser_ci_run","benchmark_ci_run")),"invalid_ci_evidence")
    paths=manifest["paths"]
    need(isinstance(paths,list) and bool(paths) and all(isinstance(p,str) and p
         and not p.startswith("/") and "\\" not in p and
         all(part not in ("",".","..",".git") for part in p.split("/"))
         for p in paths),"invalid_reviewed_paths")
    need(paths==sorted(set(paths)),"duplicate_or_unsorted_paths")
    retired=retirement_proof(manifest)
    need(not any(p.startswith(("infra/","packages/","scripts/sync-","scripts/vivelavita-"))
         or p in ("scripts/parse-csv.mjs","scripts/check-vivelavita-health.mjs")
         for p in paths if p not in retired),"supplier_or_platform_change_requires_separate_review")
    return manifest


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


def validate_geo_routes(port,public=False,legacy=False):
    # The installed proxy must discard spoofed public country/forwarding headers.
    if public:
        for country in ("PT","DE"):
            document(port,"/",country,"en","/" if legacy else "/en/inicio",public=True)
    else:
        for country,language in (("PT","pt-PT"),("ES","es"),("FR","fr"),("DE","de"),
                                 ("GB","en"),("BR","en"),("ZZ","en")):
            prefix="pt" if language=="pt-PT" else language
            document(port,"/",country,language,"/" if legacy else "/"+prefix+"/inicio")
    _,catalog=document(port,"/pt/catalogo","DE","pt-PT","/pt/catalogo",public=public)
    need("af=WBOCBOLI" in catalog,"affiliate_link_missing")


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
        rows=json.loads(body)["products"]
        need(isinstance(rows,list) and 200<=len(rows)<=300 and len({p["id"] for p in rows})==len(rows),"international_api_count")
        need(all(p.get("contentLanguage","pt-PT") in ("pt-PT",language) and
                 all(isinstance(p.get(k),str) and p[k].strip() for k in ("name","description")) for p in rows),"international_api_language")
        # The API declares every language actually rendered, in first-use order.
        # A partial translation must declare both languages and retain the PT text.
        declared=[v.strip() for v in headers.get("content-language","").split(",")]
        actual={p.get("contentLanguage","pt-PT") for p in rows}
        cache={v.strip().lower() for v in headers.get("cache-control","").split(",")}
        need(len(declared)==len(actual) and set(declared)==actual and
             {"private","no-store"}<=cache and "public" not in cache,"international_api_headers")
        data[language]=rows
    source={p["id"]:p for p in data["pt-PT"]}
    for language,rows in data.items():
        need({p["id"] for p in rows}==set(source),"international_api_identity")
        for p in rows:
            expected=source[p["id"]]
            if p.get("contentLanguage","pt-PT")=="pt-PT":
                need(all(p[k]==expected[k] for k in ("name","description")),"international_api_fallback_text")
            need({k:v for k,v in p.items() if k not in ("name","description","contentLanguage")}==
                 {k:v for k,v in expected.items() if k not in ("name","description","contentLanguage")},"international_api_offer")
    return data


GUIDES={"/guias","/guias/primeira-compra","/guias/materiais","/guias/privacidade"}


def international_paths(snapshot,legacy=False):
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
    for path,labels in groups.items():labels["x-default"]=path if legacy else labels["pt-pt"]
    urls={norm(BASE+path) for path in (land|product|{"/guias"} if legacy else GUIDES)}
    urls.update(norm(BASE+dest) for labels in groups.values() for dest in labels.values())
    return urls,groups


def validate_international(port,snapshot,public=False,legacy=False):
    need(language_api_snapshot(port,public)==snapshot,"international_translation_or_offer_changed")
    expected,groups=international_paths(snapshot,legacy)
    urls=[e.text for e in ET.fromstring(fetch(port,"/sitemap.xml",public=public)[1]).iter() if e.tag.endswith("loc")]
    alias=[e.text for e in ET.fromstring(fetch(port,"/sitemap-search.xml",public=public)[1]).iter() if e.tag.endswith("loc")]
    need(urls==alias==fetch(port,"/sitemap.txt",public=public)[1].splitlines(),"international_sitemap_parity")
    need(len(urls)==len(set(urls))==len(expected) and {norm(u) for u in urls}==expected,"international_sitemap_exact_set")
    by_language={code:language for _,language,code in INTERNATIONAL_LOCALES}
    if not legacy:
        by_language["x-default"]="pt-PT"
        for path in sorted(GUIDES):
            a,html=document(port,path,"DE","pt-PT",path,public=public)
            need(not a.alts and (path=="/guias" or '"@type":"Article"' in html),"guide_metadata")
    def check_cluster(path,labels,selected=None):
        expected_alts={code:norm(BASE+dest) for code,dest in labels.items()}
        for code,dest in labels.items():
            if code=="x-default" and not legacy:continue  # already verified under pt-pt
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


# Hold the selector predecessor outside the operational pair until the
# first ordinary post-refill midnight verification. Never overwrite a hold.
SELECTOR_PREDECESSOR="0eea60bc552aa86cc0c03f44e5ffb47ae86ce3b6"


def retire_release(revision,preflight=False):
    need(SHA.fullmatch(revision),"unsafe_retirement_revision")
    source=ROOT/"releases"/revision
    if revision!=SELECTOR_PREDECESSOR:
        if not preflight:clean_exact(source)
        return
    hold=ROOT/"infra"/".pre-midnight-rollback-20261230"
    need(not os.path.lexists(hold) and hold.parent.resolve()==hold.parent
         and source.is_dir() and source.resolve()==source
         and source.stat().st_dev==hold.parent.stat().st_dev,"unsafe_midnight_reserve")
    if preflight:return
    need(no_consumers(source),"midnight_reserve_in_use")
    hold.mkdir(mode=0o700)
    try:os.rename(source,hold/revision)
    except BaseException:
        hold.rmdir()
        raise
    print("SELECTOR_PREDECESSOR_RESERVED=PASS",flush=True)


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


def read_release_pointers():
    current=ROOT/"current"
    previous=ROOT/"infra/previous-release.txt"
    need(current.is_symlink() and previous.is_file() and previous.resolve()==previous,
         "unsafe_release_pointer")
    pointers=(os.readlink(current),previous.read_text().strip())
    need(all(re.fullmatch(r"releases/[0-9a-f]{40}/app",p) for p in pointers)
         and pointers[0]!=pointers[1],"invalid_release_pointers")
    releases=ROOT/"releases"
    need(releases.is_dir() and releases.resolve()==releases,"unsafe_releases_root")
    names={p.split("/")[1] for p in pointers}
    need({p.name for p in releases.iterdir()}==names
         and all(p.is_dir() and p.resolve()==p for p in releases.iterdir()),"unexpected_releases")
    need(all((ROOT/p).is_dir() and (ROOT/p).resolve()==ROOT/p for p in pointers),"missing_release")
    return tuple(p.split("/")[1] for p in pointers)


def validate_existing_international(port=3418):
    """Prove the installed international baseline using its actual approved data.
    A concurrent source change invalidates this snapshot, not the live catalogue.
    """
    identity=international_source_identity()
    snapshot=language_api_snapshot(port)
    # The sole pre-consolidation baseline, also used during rollback.
    legacy=os.readlink(ROOT/"current")=="releases/558019d9835b8d2438658516f3bf2d7fc0e1b037/app"
    for public in (False,True):
        validate_geo_routes(port,public=public,legacy=legacy)
        validate_international(port,snapshot,public=public,legacy=legacy)
        validate_titles(port,public=public)
    need(international_source_identity()==identity,"international_source_changed_during_baseline")
    print("INTERNATIONAL_CURRENT_BASELINE=PASS",flush=True)
    return identity,snapshot


def verify_release_ops(old_ops,new_ops):
    """An application-only release may not change installed supplier operations."""
    names=("sync-vivelavita.mjs","parse-csv.mjs","vivelavita-selection.json",
           "check-vivelavita-health.mjs","vivelavita-selection-policy.mjs")
    timer="sexshop-vivelavita-sync.timer"
    for folder in (old_ops,new_ops):
        need(folder.is_dir() and folder.resolve()==folder
             and {p.name for p in folder.iterdir()}==set(names)|{timer}
             and all(p.is_file() and p.resolve()==p for p in folder.iterdir()),"unsafe_release_ops")
    for name in names:
        live=ROOT/"scripts"/name
        need(live.is_file() and live.resolve()==live,"unsafe_supplier_runtime")
        need(live.read_bytes()==(old_ops/name).read_bytes()==(new_ops/name).read_bytes(),
             "supplier_runtime_changed_"+name)
    timer_path=Path("/etc/systemd/system")/timer
    need(timer_path.is_file() and timer_path.resolve()==timer_path
         and timer_path.read_bytes()==(old_ops/timer).read_bytes()==(new_ops/timer).read_bytes(),
         "supplier_timer_changed")
    need(b"OnCalendar=*-*-* 00:00:00 Europe/Lisbon" in timer_path.read_bytes().splitlines(),
         "supplier_midnight_schedule_changed")
    run("systemctl","is-active","--quiet",timer)
    run("systemctl","is-active","--quiet","sexshop-google-localization-retry.timer")
    print("INTERNATIONAL_SUPPLIER_OPS_PRESERVED=PASS",flush=True)


def inspect_installed_release(expected,rollback):
    """Read-only check for maintenance PRs; never create a release or stage."""
    need(read_release_pointers()==(expected,rollback),"baseline_mismatch")
    active();direct_listener(3418);geo_environment()
    geo=geo_identity();lowcost=lowcost_identity()
    run("nginx","-t")
    verify_release_ops(ROOT/"releases"/expected/"ops",ROOT/"releases"/expected/"ops")
    identity,_=validate_existing_international()
    need(read_release_pointers()==(expected,rollback) and international_source_identity()==identity,
         "baseline_changed_during_inspection")
    need(geo_identity()==geo and lowcost_identity()==lowcost,"baseline_environment_changed")
    print("INTERNATIONAL_RELEASE_BASELINE_READ_ONLY=PASS current="+expected+" rollback="+rollback,flush=True)


def deploy(stage,preview_only=False):
    need(ROOT.resolve()==ROOT and stage.parent==ROOT/".incoming" and stage.resolve()==stage,"unsafe_project_stage")
    manifest=validate_release_manifest(json.loads((stage/"manifest.json").read_text()))
    target,old,retired=(manifest[k] for k in ("source_commit","previous_active","previous_rollback"))
    need({p.name for p in stage.iterdir()}=={"release.tgz","release.sha256","manifest.json"},"unexpected_stage")
    need(all(p.is_file() and p.resolve()==p for p in stage.iterdir()),"unsafe_stage_files")
    release=ROOT/"releases"/target
    previous=ROOT/"infra/previous-release.txt"
    lock=ROOT/"infra/.supplier-alignment.lock"
    with lock.open("a") as handle:
        fcntl.flock(handle,fcntl.LOCK_EX|fcntl.LOCK_NB)
        active();lowcost=lowcost_identity();direct_listener(3418)
        geo=geo_identity();geo_environment()
        need(not run("ss","-H","-ltn","sport = :3419").strip(),"preview_port_in_use")
        need(run("runuser","-u","ubuntu","--","git","ls-remote","--exit-code",
                 "https://github.com/martaxi-boss/Sexshop.git","refs/heads/main").decode().split()[0]==target,
             "source_main_moved")
        need(read_release_pointers()==(old,retired),"baseline_mismatch")
        retire_release(retired,preflight=True)
        need(not os.path.lexists(release),"target_release_exists")
        need(not os.path.lexists(ROOT/".private/vivelavita-transfer.pem"),"unexpected_transfer_key")
        need((ROOT/".private/vivelavita-feed-url").is_file(),"supplier_state_missing")
        with (stage/"release.tgz").open("rb") as stream:
            need(hashlib.file_digest(stream,"sha256").hexdigest()==(stage/"release.sha256").read_text().split()[0],
                 "transfer_checksum")
        run("nginx","-t")
        # No legacy sitemap counts, initial R9 staging, provider calls or
        # reinstalls: the currently installed international release is the baseline.
        identity,snapshot=validate_existing_international()
        old_previous=previous.read_bytes();old_prev_stat=previous.stat()
        node=str(ROOT/"runtimes/node26/node")
        made_release=False;switched=False;process=None
        def unchanged(reason):
            need(international_source_identity()==identity,reason)
        try:
            release.mkdir(mode=0o755);made_release=True
            run("tar","--no-same-owner","-xzf",str(stage/"release.tgz"),"-C",str(release),timeout=120)
            run("chown","-R","ubuntu:ubuntu",str(release),timeout=120)
            verify_release_ops(ROOT/"releases"/old/"ops",release/"ops")
            run(node,str(ROOT/"scripts/check-vivelavita-health.mjs"))
            process=subprocess.Popen(["runuser","-u","ubuntu","--","env","PORT=3419","HOSTNAME=127.0.0.1",
                "NODE_ENV=production","NEXT_PUBLIC_LAUNCH=true","SEVELORA_GEO_LANGUAGE_ENABLED=true",
                "VIVELAVITA_CATALOG_PATH="+str(ROOT/"data/vivelavita-catalog.json"),
                node,str(release/"app/apps/ecommerce-shop-demo/server.js")],
                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
            ready(3419);direct_listener(3419)
            validate_geo_routes(3419)
            validate_international(3419,snapshot);validate_titles(3419)
            unchanged("international_source_changed_during_preview")
            stop_preview(process);process=None
            if preview_only:
                clean_exact(release);made_release=False
                clean_exact(stage)
                need(read_release_pointers()==(old,retired) and previous.read_bytes()==old_previous,
                     "preview_changed_release")
                active()
                need(geo_identity()==geo and lowcost_identity()==lowcost,"preview_environment_changed")
                unchanged("international_source_changed_before_preview_close")
                print("INTERNATIONAL_SEO_PREVIEW=PASS no_public_writes",flush=True)
                return
            unchanged("international_source_changed_before_switch")
            atomic_link(ROOT/"current","releases/"+target+"/app");switched=True
            run("systemctl","restart",UNIT);ready(3418);direct_listener(3418)
            geo_environment()
            for public in (False,True):
                validate_geo_routes(3418,public=public)
                validate_international(3418,snapshot,public=public)
                validate_titles(3418,public=public)
            unchanged("international_source_changed_during_publish")
            active()
            need(geo_identity()==geo and lowcost_identity()==lowcost,"other_project_or_geo_changed")
            verify_release_ops(ROOT/"releases"/old/"ops",release/"ops")
            run(node,str(ROOT/"scripts/check-vivelavita-health.mjs"))
            unchanged("international_source_changed_before_commit")
            print("INTERNATIONAL_TRANSLATIONS_PRESERVED=PASS catalogue_and_overlay_unchanged",flush=True)
            atomic_write(previous,("releases/"+old+"/app\n").encode(),stat.S_IMODE(old_prev_stat.st_mode),
                         (old_prev_stat.st_uid,old_prev_stat.st_gid))
        except BaseException:
            if process:stop_preview(process)
            if switched:
                atomic_link(ROOT/"current","releases/"+old+"/app")
                run("systemctl","restart",UNIT);ready(3418);direct_listener(3418)
            if previous.read_bytes()!=old_previous:
                atomic_write(previous,old_previous,stat.S_IMODE(old_prev_stat.st_mode),(old_prev_stat.st_uid,old_prev_stat.st_gid))
            geo_environment()
            # A nightly refresh may have changed the source while the candidate
            # was tested. Validate the restored release against the current
            # data, never overwrite the new catalogue with an earlier snapshot.
            validate_existing_international();active()
            need(geo_identity()==geo and lowcost_identity()==lowcost,"rollback_environment_changed")
            if made_release and no_consumers(release):clean_exact(release)
            need(read_release_pointers()==(old,retired),"rollback_release_inventory")
            print("SEVELORA_DEPLOY_ROLLBACK=RESTORED",flush=True)
            raise
        # Preserve the previous active release as the sole rollback; retire only
        # the exact older release, using the existing consumer/mount checks.
        need(os.readlink(ROOT/"current")=="releases/"+target+"/app"
             and previous.read_text().strip()=="releases/"+old+"/app","release_readback")
        retire_release(retired)
        clean_exact(stage)
        need(read_release_pointers()==(target,old),"release_inventory")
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
            allowed={"release.tgz","release.sha256","manifest.json"}
            if {p.name for p in stage.iterdir()}<=allowed and all(p.is_file() and p.resolve()==p for p in stage.iterdir()) and no_consumers(stage):
                clean_exact(stage)
                print("REJECTED_RELEASE_STAGING_CLEANED=PASS",flush=True)
        raise
