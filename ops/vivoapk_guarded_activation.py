#!/usr/bin/env python3
"""Guarded activation of the installed VivoAPK acceptance service."""
import json, os, stat, subprocess, time, urllib.error, urllib.request
from pathlib import Path
UNIT="vivoapk-bridge.service"
CONF=Path("/etc/vivoapk/acceptance.env")
LOCAL="http://127.0.0.1:18096/System/Info/Public"
PUBLIC="https://serveriptv.duckdns.org/System/Info/Public"
out={"pass":False,"stage":"preflight","public_route_changed":False,"tokens_changed":False}
started=False
enabled_before=False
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
try:
    require(os.geteuid()==0,"root_required")
    require(CONF.is_file() and not CONF.is_symlink(),"private_config_missing")
    s=CONF.stat()
    require(s.st_uid==0 and stat.S_IMODE(s.st_mode)==0o600,"private_config_permissions")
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
    require(run("nginx","-t").returncode==0,"nginx_invalid_after")
    out.update(pass_=True,stage="acceptance_active",service_active=True,service_enabled=True)
    out["pass"]=out.pop("pass_")
except Exception as e:
    out["reason"]=str(e) if isinstance(e,RuntimeError) else type(e).__name__
finally:
    if not out["pass"] and started:
        run("systemctl","stop",UNIT,timeout=30)
        if not enabled_before:
            run("systemctl","disable",UNIT,timeout=20)
    out["service_active_after"]=run("systemctl","is-active",UNIT).stdout.strip()
    out["service_enabled_after"]=run("systemctl","is-enabled",UNIT).stdout.strip()
    out["nginx_active_after"]=run("systemctl","is-active","nginx.service").stdout.strip()
print("VIVOAPK_GUARDED_ACTIVATION="+json.dumps(out,separators=(",",":"),sort_keys=True))
raise SystemExit(0 if out["pass"] else 1)
