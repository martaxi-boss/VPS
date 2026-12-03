#!/usr/bin/env python3
"""Read-only VivoAPK public reachability audit; emits no secrets."""
import json, os, re, socket, ssl, stat, subprocess, urllib.error, urllib.request
from pathlib import Path
UNIT="vivoapk-bridge.service"
HOST="serveriptv.duckdns.org"
PORT=18096
CONF=Path("/etc/vivoapk/acceptance.env")
out={"pass":False,"changed":False,"secrets_read":False}
def run(*a,timeout=15):
    return subprocess.run(a,capture_output=True,text=True,timeout=timeout)
def http(url,timeout=8):
    req=urllib.request.Request(url,headers={"Accept":"application/json","User-Agent":"VivoAPK-Reachability-Audit/1.0"})
    try:
        with urllib.request.urlopen(req,timeout=timeout) as r:
            return {"status":r.status,"content_type":r.headers.get_content_type()}
    except urllib.error.HTTPError as e:
        return {"status":e.code,"content_type":e.headers.get_content_type() if e.headers else ""}
    except Exception as e:
        return {"error":type(e).__name__}
try:
    out["service_active"]=run("systemctl","is-active",UNIT).stdout.strip()
    out["service_enabled"]=run("systemctl","is-enabled",UNIT).stdout.strip()
    show=run("systemctl","show",UNIT,"-p","LoadState","-p","ActiveState","-p","SubState","-p","FragmentPath").stdout
    out["unit"]=dict(x.split("=",1) for x in show.splitlines() if "=" in x)
    out["config_present"]=CONF.is_file() and not CONF.is_symlink()
    if out["config_present"]:
        s=CONF.stat()
        out["config_private"]=s.st_uid==0 and stat.S_IMODE(s.st_mode)==0o600
    ss=run("ss","-H","-ltn").stdout.splitlines()
    out["listener_18096"]=any(re.search(r"(?:127\.0\.0\.1|\[::1\]):18096\b",x) for x in ss)
    out["listener_443"]=any(re.search(r":443\b",x) for x in ss)
    out["nginx_active"]=run("systemctl","is-active","nginx.service").stdout.strip()
    out["nginx_valid"]=run("nginx","-t").returncode==0
    nt=run("nginx","-T",timeout=20)
    text=nt.stdout
    blocks=[]
    for m in re.finditer(r"server\s*\{.*?\n\}",text,re.S):
        b=m.group(0)
        if HOST in b or "18096" in b or "8920" in b:
            blocks.append(b)
    joined="\n".join(blocks)
    out["route_server_name"]=HOST in joined
    out["route_to_18096"]="18096" in joined
    out["route_to_8920"]="8920" in joined
    out["route_websocket"]=("proxy_set_header Upgrade" in joined and "proxy_set_header Connection" in joined)
    route_files=[]
    proxy_targets=[]
    seen=set()
    for root in (Path("/etc/nginx/sites-enabled"),Path("/etc/nginx/conf.d")):
        if not root.is_dir():
            continue
        for p in root.iterdir():
            try:
                target=p.resolve(strict=True)
                if target in seen or not target.is_file():
                    continue
                seen.add(target)
                content=target.read_text()
                if HOST not in content:
                    continue
                route_files.append(str(target))
                proxy_targets.extend(re.findall(r"proxy_pass\\s+([^;\\s]+)",content))
            except (OSError,UnicodeError):
                continue
    out["route_files"]=sorted(route_files)
    out["proxy_targets"]=sorted(set(proxy_targets))
    directives=[]
    for f in route_files:
        try:
            for line in Path(f).read_text().splitlines():
                stripped=line.strip()
                if re.search(r"^(?:set\\s+\\$|upstream\\s+|server\\s+(?:127\\.|localhost|unix:)|proxy_pass\\s+|include\\s+|location\\s+|return\\s+|try_files\\s+|fastcgi_pass\\s+|grpc_pass\\s+)",stripped):
                    directives.append(stripped[:300])
        except (OSError,UnicodeError):
            pass
    for f in route_files:
        try:
            content=Path(f).read_text()
            directives.extend(x.strip()[:300] for x in re.findall(r"(?:proxy_pass|include|location|set\\s+\\$|fastcgi_pass|grpc_pass|return|error_page)\\s+[^;{}]+[;{]",content))
        except (OSError,UnicodeError):
            pass
    out["route_directives"]=sorted(set(directives))
    normalized=[]
    for f in route_files:
        try:
            for n,line in enumerate(Path(f).read_text().splitlines(),1):
                q=line.strip()
                if not q or q.startswith("#"):
                    continue
                q=re.sub(r"(ssl_certificate(?:_key)?\\s+)[^;]+",r"\\1<PRESERVED>",q)
                q=re.sub(r"(?<!127\\.0\\.0\\.)\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b","<IP>",q)
                normalized.append(str(n)+":"+q[:500])
        except (OSError,UnicodeError):
            pass
    out["route_config_normalized"]=normalized
    cat=run("systemctl","cat",UNIT).stdout
    out["unit_uses_acceptance_env"]="/etc/vivoapk/acceptance.env" in cat
    out["unit_mentions_18096"]="18096" in cat
    try:
        ips=sorted({x[4][0] for x in socket.getaddrinfo(HOST,443,type=socket.SOCK_STREAM)})
        out["dns_answers"]=len(ips)
    except Exception as e:
        out["dns_error"]=type(e).__name__
    out["loopback"]=http("http://127.0.0.1:18096/System/Info/Public")
    out["public_https"]=http("https://"+HOST+"/System/Info/Public")
    out["pass"]=True
except Exception as e:
    out["error"]=type(e).__name__
print("VIVOAPK_REACHABILITY_AUDIT="+json.dumps(out,separators=(",",":"),sort_keys=True))
raise SystemExit(0 if out["pass"] else 1)
