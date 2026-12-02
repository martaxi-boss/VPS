#!/usr/bin/env python3
"""Configure ONLY an explicitly supplied new origin, not legacy secrets."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import urllib.parse
import urllib.request
import urllib.error

ROOT = Path("/srv/projects/Vivoapk")
CONF = Path("/etc/vivoapk/acceptance.env")
UNIT = "vivoapk-bridge.service"
SHA = "164633fe0f3d629ee0137f305d3d4a45fbca4c09"
BIN_SHA = "e8c2d4409a2b2ef86b1f133881912ce893da00a67d959fda743db4da12ccea40"
URL = "http://127.0.0.1:18096"
made_config = False
made_dir = False
started = False
stage = "validate_explicit_origin"

def require(ok, label):
    if not ok:
        raise RuntimeError(label)

def run(*args, timeout=15):
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)

def checked(*args, label, timeout=15):
    p = run(*args, timeout=timeout)
    require(p.returncode == 0, label)
    return p.stdout

def sha(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def origin(value, allow_http, additional=False):
    require(isinstance(value, str) and 0 < len(value) <= 1024, "origin_required")
    require(re.fullmatch(r"https?://[A-Za-z0-9._:\[\]-]+(?:/[A-Za-z0-9._~%/-]*)?", value) is not None, "origin_format")
    p = urllib.parse.urlsplit(value)
    require(p.hostname and not p.username and not p.password and not p.query and not p.fragment, "origin_format")
    require(p.hostname.lower() not in ("serveriptv.duckdns.org", "localhost", "127.0.0.1", "::1"), "origin_not_provider")
    require(p.scheme == "https" or allow_http, "http_not_authorized")
    if additional:
        require(p.path in ("", "/"), "additional_origin_must_be_host")
    return value.rstrip("/")

def origins(raw, allow_http):
    require(isinstance(raw, str) and len(raw) <= 8192, "origin_list_format")
    if not raw.strip():
        return ""
    return ",".join(origin(s.strip(), allow_http, True) for s in raw.split(","))

try:
    raw = sys.stdin.buffer.read(20001)
    require(len(raw) <= 20000, "input_limit")
    cfg = json.loads(raw)
    require(set(cfg) == {"origin", "allow_http", "media", "artwork"}, "input_fields")
    require(type(cfg["allow_http"]) is bool, "http_flag")
    base = origin(cfg["origin"], cfg["allow_http"])
    media = origins(cfg["media"], cfg["allow_http"])
    artwork = origins(cfg["artwork"], cfg["allow_http"])
    stage = "preflight"
    require(os.geteuid() == 0, "root_required")
    require(ROOT.is_dir() and ROOT.resolve() == ROOT, "installed_root_missing")
    receipt = ROOT / "ACCEPTANCE_RELEASE.json"
    require(receipt.is_file() and not receipt.is_symlink() and receipt.stat().st_uid == 0, "receipt_missing")
    r = json.loads(receipt.read_text())
    require(r.get("candidate_sha") == SHA and r.get("binary_sha256") == BIN_SHA and r.get("status") == "installed-private-inactive", "receipt_mismatch")
    require(sha(ROOT / "connector/vivoapk") == BIN_SHA, "binary_mismatch")
    v = dict(x.split("=", 1) for x in checked("systemctl", "show", UNIT, "-p", "LoadState", "-p", "ActiveState", "-p", "FragmentPath", "-p", "DropInPaths", label="unit_check").splitlines() if "=" in x)
    require(v.get("LoadState") == "loaded" and v.get("ActiveState") == "inactive" and v.get("FragmentPath") == "/etc/systemd/system/" + UNIT and not v.get("DropInPaths"), "unexpected_unit")
    require(run("systemctl", "is-enabled", UNIT).returncode != 0, "unit_unexpectedly_enabled")
    require(not checked("ss", "-H", "-ltn", "sport = :18096", label="port_check").strip(), "port_occupied")
    require(not os.path.lexists(CONF), "configuration_already_exists_no_overwrite")
    if not os.path.lexists(CONF.parent):
        CONF.parent.mkdir(mode=0o700)
        made_dir = True
    st = CONF.parent.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and stat.S_IMODE(st.st_mode) == 0o700 and CONF.parent.resolve() == CONF.parent, "config_directory_permissions")
    stage = "write_new_private_configuration"
    fd = os.open(CONF, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    made_config = True
    with os.fdopen(fd, "w") as f:
        f.write("VIVOAPK_XTREAM_ORIGIN=" + base + "\n")
        f.write("VIVOAPK_ALLOW_HTTP_ORIGIN=" + ("1" if cfg["allow_http"] else "0") + "\n")
        f.write("VIVOAPK_MEDIA_ORIGINS=" + media + "\n")
        f.write("VIVOAPK_ARTWORK_ORIGINS=" + artwork + "\n")
        f.flush()
        os.fsync(f.fileno())
    stage = "private_start"
    started = True
    checked("systemctl", "start", UNIT, label="start_failed", timeout=35)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    ready = False
    for _ in range(25):
        try:
            with opener.open(URL + "/System/Info/Public", timeout=2) as res:
                info = json.load(res)
                ready = res.status == 200 and info.get("ServerName") == "VivoAPK" and info.get("Version") == "12.4.0" and info.get("LocalAddress") == "https://serveriptv.duckdns.org"
            if ready:
                break
        except (OSError, ValueError):
            pass
        time.sleep(0.5)
    require(ready and run("systemctl", "is-active", UNIT).returncode == 0, "local_readiness_failed")
    with opener.open(URL + "/web/index.html", timeout=5) as res:
        require(res.status == 200 and hashlib.sha256(res.read(2*1024*1024)).hexdigest() == sha(ROOT / "web/index.html"), "official_web_check")
    try:
        with opener.open(URL + "/Items", timeout=5):
            raise RuntimeError("anonymous_catalog_not_denied")
    except urllib.error.HTTPError as e:
        require(e.code == 401, "anonymous_catalog_not_denied")
    sockets = checked("ss", "-H", "-ltn", "sport = :18096", label="listener_check").splitlines()
    require(len(sockets) == 1 and sockets[0].split()[3] == "127.0.0.1:18096", "nonprivate_listener")
    checked("nginx", "-t", label="nginx_check")
    require(all(run("systemctl", "is-active", s).returncode == 0 for s in ("nginx.service", "postgresql.service")), "shared_services_check")
    r["status"] = "installed-private-running"
    r["private_discovery_verified"] = True
    r["production_authorized"] = False
    tmp = ROOT / ".acceptance-receipt.new"
    with open(tmp, "x") as f:
        json.dump(r, f, indent=2)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, receipt)
    print(json.dumps({"pass": True, "candidate_sha": SHA, "private_service_running": True, "official_web_verified": True, "anonymous_catalog_denied": True, "public_route_changed": False, "real_client_acceptance": False}))
except Exception as e:
    if started:
        run("systemctl", "stop", UNIT, timeout=25)
    if made_config:
        CONF.unlink(missing_ok=True)
    if made_dir:
        try:
            CONF.parent.rmdir()
        except OSError:
            pass
    # Fixed labels only: never print input, URL, subprocess output or exception data from parsing.
    label = str(e) if isinstance(e, RuntimeError) else type(e).__name__
    print(json.dumps({"pass": False, "stage": stage, "reason": label, "public_route_changed": False}))
    raise SystemExit(1)
