#!/usr/bin/env python3
"""Guarded VivoAPK activation with atomic dedicated Nginx route migration."""
import json, os, stat, subprocess, tempfile, time, urllib.error, urllib.request
from pathlib import Path
UNIT="vivoapk-bridge.service"
CONF=Path("/etc/vivoapk/acceptance.env")
ROUTE=Path("/etc/nginx/conf.d/jellyfin-serveriptv.conf")
LOCAL="http://127.0.0.1:18096/System/Info/Public"
PUBLIC="https://serveriptv.duckdns.org/System/Info/Public"
out={"pass":False,"stage":"preflight","public_route_changed":False,"tokens_changed":False}
started=False
enabled_before=False
route_changed=False
original=None
route_meta=None
def run(*a,timeout=20):
    return subprocess.run(a,capture_output=True,text=True,timeout=timeout)
def require(ok,label):
    if not ok: raise RuntimeError(label)
def get(url,timeout=5):
    req=urllib.request.Request(url,headers={"Accept":"application/json","User-Agent":"VivoAPK-Acceptance/1.0"})
    try:
        with urllib.request.urlopen(req,timeout=timeout) as r:
            body=r.read(65537)
            require(len(body)<=65536,"response_limit")
            try: data=json.loads(body)
            except ValueError: data={}
            return r.status,r.headers.get_content_type(),data
    except urllib.error.HTTPError as e:
        e.close()
        return e.code,e.headers.get_content_type() if e.headers else "",{}
def atomic_write(path,data,meta):
    fd,tmp=tempfile.mkstemp(prefix=".vivoapk-route-",dir=str(path.parent))
    try:
        os.write(fd,data.encode())
        os.fsync(fd)
        os.fchmod(fd,stat.S_IMODE(meta.st_mode))
        os.fchown(fd,meta.st_uid,meta.st_gid)
        os.close(fd); fd=-1
        os.replace(tmp,path)
        d=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
        try: os.fsync(d)
        finally: os.close(d)
    finally:
        if fd>=0: os.close(fd)
        try: os.unlink(tmp)
        except FileNotFoundError: pass
try:
    require(os.geteuid()==0,"root_required")
    require(CONF.is_file() and not CONF.is_symlink(),"private_config_missing")
    cs=CONF.stat()
    require(cs.st_uid==0 and stat.S_IMODE(cs.st_mode)==0o600,"private_config_permissions")
    require(ROUTE.is_file() and not ROUTE.is_symlink() and ROUTE.resolve()==ROUTE,"route_file_invalid")
    route_meta=ROUTE.stat()
    require(route_meta.st_uid==0,"route_not_root_owned")
    original=ROUTE.read_text()
    require(original.count("upstream jellyfin_pink_backend {")==1,"legacy_upstream_anchor")
    require(original.count("server unix:/srv/projects/jellyfin-server/run/jellyfin.sock;")==1,"legacy_socket_anchor")
    require(original.count("proxy_pass http://jellyfin_pink_backend;")==2,"legacy_proxy_anchor")
    require("serveriptv.duckdns.org" in original,"route_host_missing")
    require(run("nginx","-t").returncode==0,"nginx_invalid")
    require(run("systemctl","is-active","nginx.service").stdout.strip()=="active","nginx_inactive")
    require(run("systemctl","is-active",UNIT).stdout.strip()=="inactive","service_not_inactive")
    enabled_before=run("systemctl","is-enabled",UNIT).stdout.strip()=="enabled"
    out["stage"]="start_private"
    require(run("systemctl","start",UNIT,timeout=35).returncode==0,"service_start_failed")
    started=True
    local_ok=False
    for _ in range(30):
        try:
            code,kind,data=get(LOCAL,1.5)
            local_ok=code==200 and kind=="application/json" and data.get("ServerName")=="VivoAPK" and data.get("LocalAddress")=="https://serveriptv.duckdns.org"
            if local_ok: break
        except Exception:
            pass
        time.sleep(0.35)
    out["local_discovery"]=local_ok
    require(local_ok,"local_discovery_failed")
    out["stage"]="migrate_dedicated_route"
    updated=original.replace("upstream jellyfin_pink_backend {","upstream vivoapk_backend {")
    updated=updated.replace("server unix:/srv/projects/jellyfin-server/run/jellyfin.sock;","server 127.0.0.1:18096;")
    updated=updated.replace("proxy_pass http://jellyfin_pink_backend;","proxy_pass http://vivoapk_backend;")
    require(updated!=original and "jellyfin_pink_backend" not in updated and "jellyfin.sock" not in updated,"route_rewrite_incomplete")
    require(updated.count("server 127.0.0.1:18096;")==1 and updated.count("proxy_pass http://vivoapk_backend;")==2,"route_rewrite_contract")
    atomic_write(ROUTE,updated,route_meta)
    route_changed=True
    require(run("nginx","-t").returncode==0,"nginx_invalid_after_route")
    require(run("systemctl","reload","nginx.service",timeout=25).returncode==0,"nginx_reload_failed")
    out["stage"]="validate_public"
    code,kind,data=get(PUBLIC,12)
    out["public_status"]=code
    out["public_json"]=kind=="application/json"
    public_ok=code==200 and out["public_json"] and data.get("ServerName")=="VivoAPK"
    out["public_discovery"]=public_ok
    require(public_ok,"public_route_not_connected")
    out["stage"]="enable_acceptance"
    require(run("systemctl","enable",UNIT,timeout=20).returncode==0,"service_enable_failed")
    require(run("systemctl","is-active",UNIT).stdout.strip()=="active","service_not_active")
    require(run("systemctl","is-enabled",UNIT).stdout.strip()=="enabled","service_not_enabled")
    require(run("nginx","-t").returncode==0,"nginx_invalid_final")
    out.update(pass_=True,stage="acceptance_active",service_active=True,service_enabled=True,public_route_changed=True)
    out["pass"]=out.pop("pass_")
except Exception as e:
    out["reason"]=str(e) if isinstance(e,RuntimeError) else type(e).__name__
    try:
        log=run("tail","-n","30","/var/log/nginx/error.log").stdout.splitlines()
        safe=[]
        for line in log[-10:]:
            line=line.replace("serveriptv.duckdns.org","<HOST>")
            line=__import__("re").sub(r"(?<!127\\.0\\.0\\.)\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b","<IP>",line)
            safe.append(line[-500:])
        out["nginx_error_tail"]=safe
    except Exception:
        out["nginx_error_tail"]=[]
finally:
    if not out["pass"]:
        if route_changed and original is not None and route_meta is not None:
            try:
                atomic_write(ROUTE,original,route_meta)
                run("nginx","-t")
                run("systemctl","reload","nginx.service",timeout=25)
                out["route_rolled_back"]=True
            except Exception:
                out["route_rolled_back"]=False
        if started:
            run("systemctl","stop",UNIT,timeout=30)
        if not enabled_before:
            run("systemctl","disable",UNIT,timeout=20)
    out["service_active_after"]=run("systemctl","is-active",UNIT).stdout.strip()
    out["service_enabled_after"]=run("systemctl","is-enabled",UNIT).stdout.strip()
    out["nginx_active_after"]=run("systemctl","is-active","nginx.service").stdout.strip()
    out["nginx_valid_after"]=run("nginx","-t").returncode==0
print("VIVOAPK_GUARDED_ACTIVATION="+json.dumps(out,separators=(",",":"),sort_keys=True))
raise SystemExit(0 if out["pass"] else 1)
