#!/usr/bin/env python3
"""Sevelora exact release, local country data and scoped rollback.
Run only from the reviewed protected infrastructure workflow.
"""
import contextlib
import fcntl
import hashlib
import ipaddress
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
        super().__init__();self.canonical=[];self.alts={};self.meta={};self.lang=None;self.h1=0
    def handle_starttag(self,tag,attrs):
        a=dict(attrs)
        if tag=="html":self.lang=a.get("lang")
        if tag=="h1":self.h1+=1
        if tag=="link" and a.get("rel")=="canonical":self.canonical.append(a.get("href"))
        if tag=="link" and a.get("rel")=="alternate" and a.get("hreflang"):
            self.alts[a["hreflang"].lower()]=a.get("href")
        if tag=="meta":self.meta[a.get("name") or a.get("property")]=a.get("content","")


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


def deploy(stage):
    need(ROOT.resolve()==ROOT and stage.parent==ROOT/".incoming" and stage.resolve()==stage,"unsafe_project_stage")
    manifest=json.loads((stage/"manifest.json").read_text())
    target,old,retired=(manifest[k] for k in ("source_commit","previous_active","previous_rollback"))
    need(all(SHA.fullmatch(x) for x in (target,old,retired)),"invalid_revision")
    need({p.name for p in stage.iterdir()}=={"release.tgz","release.sha256","manifest.json","countries.conf","countries.sha256"},"unexpected_stage")
    release=ROOT/"releases"/target
    previous=ROOT/"infra/previous-release.txt"
    lock=ROOT/"infra/.supplier-alignment.lock"
    with lock.open("a") as handle:
        fcntl.flock(handle,fcntl.LOCK_EX|fcntl.LOCK_NB)
        active();lowcost=lowcost_identity();direct_listener(3418)
        need(not run("ss","-H","-ltn","sport = :3419").strip(),"preview_port_in_use")
        need((ROOT/"releases").resolve()==ROOT/"releases" and not (ROOT/"releases").is_symlink(),"unsafe_releases_root")
        need(run("runuser","-u","ubuntu","--","git","ls-remote","--exit-code","https://github.com/martaxi-boss/Sexshop.git","refs/heads/main").decode().split()[0]==target,"source_main_moved")
        need(os.readlink(ROOT/"current")=="releases/"+old+"/app" and previous.read_text().strip()=="releases/"+retired+"/app","baseline_mismatch")
        need({p.name for p in (ROOT/"releases").iterdir()}=={old,retired},"unexpected_releases")
        need((ROOT/".private/vivelavita-feed-url").is_file() and (ROOT/"data/vivelavita-catalog.json").is_file(),"supplier_state_missing")
        need(not os.path.lexists(release) and not os.path.lexists(GEO) and not os.path.lexists(DROP),"existing_geo_or_release_needs_review")
        for filename,checksum in (("release.tgz","release.sha256"),("countries.conf","countries.sha256")):
            need(hashlib.file_digest((stage/filename).open("rb"),"sha256").hexdigest()==(stage/checksum).read_text().split()[0],"transfer_checksum")
        # Inspect the actual active proxy, not a presumed template.
        dumped=run("nginx","-T").decode()
        sections=re.findall(r"# configuration file ([^\n]+):\n(.*?)(?=\n# configuration file |\Z)",dumped,re.S)
        candidates=[Path(name).resolve() for name,body in sections if re.search(r"\bserver_name\s+sevelora\.eu\s*;",body)]
        need(candidates==[NGINX] and not NGINX.is_symlink(),"active_vhost_unexpected")
        before=NGINX.read_bytes();st=NGINX.stat()
        text=before.decode()
        need("sevelora_country" not in dumped and "X-Sevelora-Country" not in text,"existing_geo_directive")
        upstream=list(re.finditer(r"(?m)^([ \t]*)proxy_pass\s+http://127\.0\.0\.1:3418/?\s*;",text))
        need(len(upstream)==1 and re.search(r"proxy_set_header\s+Host\s+",text),"unexpected_proxy_layout")
        # Use the original peer even if another virtual host uses realip.
        nginx_version=subprocess.run(["nginx","-V"],capture_output=True,check=True).stderr
        need(b"--with-http_realip_module" in nginx_version,"realip_module_missing")
        addresses=run("getent","ahostsv4","sevelora.eu").decode().splitlines()
        need({line.split()[0] for line in addresses}=={"146.59.145.3"},"unexpected_public_proxy_chain")
        match=upstream[0]
        # Verify the generated country table cannot classify the local test peer.
        local_peers=(ipaddress.ip_address("127.0.0.1"),ipaddress.ip_address("::1"))
        for line in (stage/"countries.conf").read_text().splitlines():
            if line.startswith("#") or not line:continue
            network=ipaddress.ip_network(line.split()[0])
            need(not any(peer.version==network.version and peer in network for peer in local_peers),"local_peer_in_country_table")
        changed="geo $realip_remote_addr $sevelora_country {\n    default ZZ;\n    include "+str(GEO/"countries.conf")+";\n}\n"+text[:match.end()]+"\n"+match[1]+"proxy_set_header X-Sevelora-Country $sevelora_country;"+text[match.end():]
        old_previous=previous.read_bytes();old_prev_stat=previous.stat()
        made_drop=False;made_drop_dir=False;made_geo=False;made_release=False;changed_nginx=False;switched=False
        process=None
        try:
            release.mkdir(mode=0o755)
            made_release=True
            run("tar","--no-same-owner","-xzf",str(stage/"release.tgz"),"-C",str(release),timeout=120)
            run("chown","-R","ubuntu:ubuntu",str(release),timeout=120)
            for name in ("sync-vivelavita.mjs","parse-csv.mjs","vivelavita-selection.json","check-vivelavita-health.mjs"):
                need((release/"ops"/name).read_bytes()==(ROOT/"releases"/old/"ops"/name).read_bytes(),"supplier_script_changed")
            node=str(ROOT/"runtimes/node26/node")
            run(node,str(ROOT/"scripts/check-vivelavita-health.mjs"))
            process=subprocess.Popen(["runuser","-u","ubuntu","--","env","PORT=3419","HOSTNAME=127.0.0.1","NODE_ENV=production","NEXT_PUBLIC_LAUNCH=true","SEVELORA_GEO_LANGUAGE_ENABLED=true","VIVELAVITA_CATALOG_PATH="+str(ROOT/"data/vivelavita-catalog.json"),node,str(release/"app/apps/ecommerce-shop-demo/server.js")],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
            ready(3419);direct_listener(3419);validate(3419);stop_preview(process);process=None
            GEO.mkdir(mode=0o755);made_geo=True
            atomic_write(GEO/"countries.conf",(stage/"countries.conf").read_bytes())
            if not DROP_DIR.exists():
                DROP_DIR.mkdir(mode=0o755);made_drop_dir=True
            need(DROP_DIR.resolve()==DROP_DIR and DROP_DIR.stat().st_uid==0 and not DROP_DIR.stat().st_mode&0o022,"unsafe_systemd_dropdir")
            atomic_write(DROP,b"[Service]\nEnvironment=SEVELORA_GEO_LANGUAGE_ENABLED=true\n");made_drop=True
            atomic_write(NGINX,changed.encode(),stat.S_IMODE(st.st_mode),(st.st_uid,st.st_gid));changed_nginx=True
            run("nginx","-t")
            run("systemctl","daemon-reload")
            atomic_link(ROOT/"current","releases/"+target+"/app");switched=True
            run("systemctl","restart",UNIT);ready(3418);direct_listener(3418)
            # Distinguish application environment errors from proxy reload errors.
            pid=run("systemctl","show",UNIT,"-p","MainPID","--value").decode().strip()
            need(pid.isdigit() and int(pid)>0,"application_pid_missing")
            flag=b"SEVELORA_GEO_LANGUAGE_ENABLED=true"
            manager_env=run("systemctl","show",UNIT,"-p","Environment","--value")
            process_env=(Path("/proc")/pid/"environ").read_bytes()
            print("SEVELORA_GEO_ENVIRONMENT="+json.dumps({"manager":flag in manager_env.split(),"process":flag in process_env.split(b"\0")},sort_keys=True),flush=True)
            validate(3418)
            print("SEVELORA_ACTIVE_BACKEND_GEO=PASS",flush=True)
            need("proxy_set_header X-Sevelora-Country $sevelora_country;" in run("nginx","-T").decode(),"active_config_country_header_missing")
            run("systemctl","reload","nginx")
            validate(3418,public=True);active()
            need(lowcost_identity()==lowcost,"other_project_changed")
            run(node,str(ROOT/"scripts/check-vivelavita-health.mjs"))
            atomic_write(previous,("releases/"+old+"/app\n").encode(),stat.S_IMODE(old_prev_stat.st_mode),(old_prev_stat.st_uid,old_prev_stat.st_gid))
        except BaseException:
            if process:stop_preview(process)
            if switched:atomic_link(ROOT/"current","releases/"+old+"/app")
            if changed_nginx:atomic_write(NGINX,before,stat.S_IMODE(st.st_mode),(st.st_uid,st.st_gid))
            if made_drop:DROP.unlink()
            if made_drop_dir and not any(DROP_DIR.iterdir()):DROP_DIR.rmdir()
            if made_geo:
                (GEO/"countries.conf").unlink(missing_ok=True);GEO.rmdir()
            if made_drop:run("systemctl","daemon-reload")
            if switched:run("systemctl","restart",UNIT)
            if changed_nginx:run("nginx","-t");run("systemctl","reload","nginx")
            atomic_write(previous,old_previous,stat.S_IMODE(old_prev_stat.st_mode),(old_prev_stat.st_uid,old_prev_stat.st_gid))
            if made_release and no_consumers(release):clean_exact(release)
            print("SEVELORA_DEPLOY_ROLLBACK=RESTORED",flush=True)
            raise
        # The old working version is retained; only the earlier inactive version
        # and this exact transfer directory are eligible for removal.
        need(os.readlink(ROOT/"current")=="releases/"+target+"/app" and previous.read_text().strip()=="releases/"+old+"/app","release_readback")
        clean_exact(ROOT/"releases"/retired)
        clean_exact(stage)
        need({p.name for p in (ROOT/"releases").iterdir()}=={old,target},"release_inventory")
        need({p.name for p in (ROOT/".incoming").iterdir()}=={"metrics"},"staging_inventory")
        active();need(lowcost_identity()==lowcost,"other_project_changed")
        print("SEVELORA_ACTIVE_COMMIT="+target,flush=True)
        print("SEVELORA_ROLLBACK_RELEASE=releases/"+old+"/app",flush=True)
        print("SEVELORA_GEO_TRUSTED_PROXY=PASS spoofed headers rejected, loopback only",flush=True)
        print("FINAL_RELEASE_HYGIENE=PASS releases=2 staging=metrics_only",flush=True)
        print("ALIGNMENT_DEPLOY=PASS",flush=True)


if __name__=="__main__":
    need(os.geteuid()==0 and len(sys.argv)==2 and re.fullmatch(r"[0-9]+",sys.argv[1]),"invalid_entrypoint")
    stage=ROOT/".incoming"/("seo-geo-"+sys.argv[1])
    try:
        deploy(stage)
    except BaseException:
        # Never leave transfer files after a safely rejected release. Preserve
        # unexpected paths for investigation rather than recursively guessing.
        if stage.is_dir() and stage.resolve()==stage:
            allowed={"release.tgz","release.sha256","manifest.json","countries.conf","countries.sha256"}
            if {p.name for p in stage.iterdir()}<=allowed and all(p.is_file() and not p.is_symlink() for p in stage.iterdir()) and no_consumers(stage):
                clean_exact(stage)
                print("REJECTED_RELEASE_STAGING_CLEANED=PASS",flush=True)
        raise
