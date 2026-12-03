#!/usr/bin/env python3
"""One-shot private provisioning of the explicitly created VivoAPK token."""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = Path("/srv/projects/Vivoapk")
CONF = Path("/etc/vivoapk/acceptance.env")
UNIT = "vivoapk-bridge.service"
SHA = "d2c81da802fe808d6feefd4758cd5dd7225c47c1"
BIN_SHA = "2d2a83b7ba48c2f4ef639a90d45760171c573bd27ee79abb88f9319e86372251"
API = "https://megaott.net/api"
LOCAL = "http://127.0.0.1:18096"
r = {"pass": False, "stage": "preflight", "config_installed": False, "public_route_changed": False, "real_client_acceptance": False}
created = False
created_dir = False
started = False

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context()))

def require(ok, label):
    if not ok:
        raise RuntimeError(label)

def run(*args, timeout=15):
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)

def checked(*args, label, timeout=15):
    p = run(*args, timeout=timeout)
    require(p.returncode == 0, label)
    return p.stdout

def digest(p):
    with open(p, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def private_file(p):
    s = p.lstat()
    return stat.S_ISREG(s.st_mode) and s.st_uid == 0 and stat.S_IMODE(s.st_mode) == 0o600 and p.resolve() == p

def status(url, headers=None, data=None, read=False, timeout=12):
    req = urllib.request.Request(url, headers=headers or {}, data=data)
    try:
        with opener.open(req, timeout=timeout) as res:
            content_type = res.headers.get_content_type()
            body = res.read(2097153) if read else b""
            require(len(body) <= 2097152, "response_limit")
            return res.status, content_type, body
    except urllib.error.HTTPError as e:
        code = e.code
        kind = e.headers.get_content_type()
        e.close()
        return code, kind, b""

def listener_absent():
    p = run("ss", "-H", "-ltn", "sport = :18096")
    return p.returncode == 0 and not p.stdout.strip()

def unit_inactive():
    return run("systemctl", "is-active", UNIT).stdout.strip() == "inactive"

try:
    require(os.geteuid() == 0, "root_required")
    raw = sys.stdin.buffer.read(4097)
    require(0 < len(raw) <= 4096, "token_length")
    token = raw.decode("ascii")
    require(re.fullmatch(r"[A-Za-z0-9._~|+/=-]+", token) is not None, "token_format")
    require(ROOT.resolve() == ROOT and ROOT.is_dir(), "project_directory")
    receipt = json.loads((ROOT / "ACCEPTANCE_RELEASE.json").read_text())
    require(receipt.get("candidate_sha") == SHA and receipt.get("binary_sha256") == BIN_SHA and receipt.get("status") == "installed-private-inactive", "receipt_mismatch")
    require(digest(ROOT / "connector/vivoapk") == BIN_SHA, "binary_mismatch")
    v = dict(x.split("=", 1) for x in checked("systemctl", "show", UNIT, "-p", "LoadState", "-p", "ActiveState", "-p", "FragmentPath", "-p", "DropInPaths", label="unit_check").splitlines() if "=" in x)
    require(v.get("LoadState") == "loaded" and v.get("ActiveState") == "inactive" and v.get("FragmentPath") == "/etc/systemd/system/" + UNIT and not v.get("DropInPaths"), "unexpected_unit")
    require(run("systemctl", "is-enabled", UNIT).stdout.strip() == "disabled", "unit_not_disabled")
    require(listener_absent(), "local_port_in_use")
    require(not os.path.lexists(CONF), "private_configuration_exists_no_overwrite")
    if os.path.lexists(CONF.parent):
        s = CONF.parent.lstat()
        require(stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and stat.S_IMODE(s.st_mode) == 0o700 and CONF.parent.resolve() == CONF.parent, "private_directory_permissions")
    require(all(run("systemctl", "is-active", s).returncode == 0 for s in ("nginx.service", "postgresql.service")), "shared_services_unavailable")
    r["stage"] = "validate_new_token"
    hdr = {"Accept": "application/json", "Authorization": "Bearer " + token}
    code, kind, _ = status(API + "/v1/user", hdr)
    r["user_http_status"] = code
    r["user_json"] = kind == "application/json"
    require(code == 200 and r["user_json"], "user_read_not_verified")
    synthetic = "vivoapk-private-probe-" + secrets.token_hex(16)
    code, kind, _ = status(API + "/v1/subscriptions/by-username?username=" + synthetic, hdr)
    r["subscription_http_status"] = code
    r["subscription_json"] = kind == "application/json"
    require(code == 404 and r["subscription_json"], "subscription_read_not_verified")
    # Compare historical listing access without consuming or exporting customer records.
    code, kind, _ = status(API + "/v1/subscriptions?page=1&per_page=1", hdr)
    r["historical_list_http_status"] = code
    r["historical_list_json"] = kind == "application/json"
    # Direct username lookup is the production contract; listing is diagnostic only.
    r["stage"] = "provision_private_config"
    if not os.path.lexists(CONF.parent):
        CONF.parent.mkdir(mode=0o700)
        created_dir = True
    fd = os.open(CONF, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    created = True
    with os.fdopen(fd, "w") as f:
        f.write("MEGA_OTT_API_BASE=" + API + "\n")
        f.write("MEGA_OTT_API_TOKEN=" + token + "\n")
        # Existing owner-approved HTTP provider leg; public client remains HTTPS.
        f.write("VIVOAPK_ALLOW_HTTP_ORIGIN=1\n")
        f.flush()
        os.fsync(f.fileno())
    require(private_file(CONF), "private_configuration_permissions")
    r["stage"] = "loopback_acceptance"
    started = True
    checked("systemctl", "start", UNIT, label="private_start_failed", timeout=35)
    ready = False
    for _ in range(25):
        try:
            code, _, body = status(LOCAL + "/System/Info/Public", read=True, timeout=1)
            info = json.loads(body)
            ready = code == 200 and info.get("ServerName") == "VivoAPK" and info.get("LocalAddress") == "https://serveriptv.duckdns.org"
            if ready:
                break
        except (OSError, ValueError):
            pass
        time.sleep(0.3)
    r["native_discovery"] = ready
    require(ready, "native_discovery_failed")
    sockets = checked("ss", "-H", "-ltn", "sport = :18096", label="listener_check").splitlines()
    require(len(sockets) == 1 and sockets[0].split()[3] == "127.0.0.1:18096", "nonprivate_listener")
    code, _, body = status(LOCAL + "/web/index.html", read=True)
    r["official_web"] = code == 200 and hashlib.sha256(body).hexdigest() == digest(ROOT / "web/index.html")
    require(r["official_web"], "official_web_failed")
    code, _, _ = status(LOCAL + "/Items")
    r["anonymous_catalog_denied"] = code == 401
    require(r["anonymous_catalog_denied"], "anonymous_catalog_not_denied")
    hdr = {"Content-Type": "application/json", "Authorization": 'MediaBrowser Client="VivoAPK Acceptance", Device="Private probe", DeviceId="acceptance-private", Version="1.0"'}
    code, _, _ = status(LOCAL + "/Users/AuthenticateByName", hdr, json.dumps({"Username": synthetic, "Pw": secrets.token_hex(16)}).encode(), timeout=20)
    r["native_negative_login_status"] = code
    require(code == 401, "negative_login_not_denied")
    r["stage"] = "private_stop"
    checked("systemctl", "stop", UNIT, label="private_stop_failed", timeout=30)
    require(unit_inactive() and listener_absent(), "private_listener_not_stopped")
    started = False
    require(run("systemctl", "is-enabled", UNIT).stdout.strip() == "disabled", "unit_enable_changed")
    checked("nginx", "-t", label="nginx_invalid")
    require(all(run("systemctl", "is-active", s).returncode == 0 for s in ("nginx.service", "postgresql.service")), "shared_services_changed")
    r.update(pass_=True, stage="private_configured_inactive", config_installed=True)
    r["pass"] = r.pop("pass_")
except Exception as e:
    r["reason"] = str(e) if isinstance(e, RuntimeError) else type(e).__name__
finally:
    if started:
        try:
            run("systemctl", "stop", UNIT, timeout=30)
        except Exception:
            pass
    r["service_inactive_after"] = unit_inactive()
    r["loopback_listener_absent_after"] = listener_absent()
    if not r["pass"] and created and r["service_inactive_after"] and r["loopback_listener_absent_after"]:
        CONF.unlink(missing_ok=True)
        if created_dir:
            try:
                CONF.parent.rmdir()
            except OSError:
                pass
    r["new_config_present_after"] = created and os.path.lexists(CONF)
    print("VIVOAPK_PRIVATE_RESULT=" + json.dumps(r, separators=(",", ":")), flush=True)
raise SystemExit(0 if r["pass"] else 1)
