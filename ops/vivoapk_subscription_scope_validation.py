#!/usr/bin/env python3
"""One-shot private Mega OTT subscription-scope validation and guarded provisioning."""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import ssl
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path("/srv/projects/Vivoapk")
CONF = Path("/etc/vivoapk/acceptance.env")
UNIT = "vivoapk-bridge.service"
SHA = "d2c81da802fe808d6feefd4758cd5dd7225c47c1"
BIN_SHA = "2d2a83b7ba48c2f4ef639a90d45760171c573bd27ee79abb88f9319e86372251"
API = "https://megaott.net/api"
LOCAL = "http://127.0.0.1:18096"
OLD_ENV = Path("/srv/projects/pink-iptv/private/systemd-env/secrets.env")
r = {
    "pass": False,
    "stage": "preflight",
    "subscription_gate": "not_run",
    "tokens_preserved": True,
    "config_installed": False,
    "public_route_changed": False,
    "real_client_acceptance": False,
}
created = False
created_dir = False
started = False

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

opener = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    NoRedirect(),
    urllib.request.HTTPSHandler(context=ssl.create_default_context()),
)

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

def read_env_value(path, key):
    if not path.is_file() or path.is_symlink():
        return ""
    for line in path.read_text().splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        if k.strip() != key:
            continue
        parts = shlex.split(v)
        return parts[0] if len(parts) == 1 else ""
    return ""

def classify_error(body):
    info = {"json": False, "reason": "forbidden_unspecified", "provider_code": "", "message_sha256": ""}
    try:
        value = json.loads(body)
        info["json"] = True
    except (ValueError, UnicodeDecodeError):
        return info
    if not isinstance(value, dict):
        return info
    code = value.get("code") or value.get("error_code") or ""
    if isinstance(code, (str, int)) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,80}", str(code)):
        info["provider_code"] = str(code)
    candidates = [value.get(k) for k in ("message", "error", "detail", "description")]
    message = " ".join(x for x in candidates if isinstance(x, str))[:4096]
    if message:
        info["message_sha256"] = hashlib.sha256(message.encode()).hexdigest()
    low = message.casefold()
    if "subscription_read" in low:
        info["reason"] = "missing_subscription_read"
    elif "ip" in low and any(x in low for x in ("allow", "restrict", "forbid", "denied")):
        info["reason"] = "ip_restricted"
    elif "token" in low and any(x in low for x in ("invalid", "revoked", "expired")):
        info["reason"] = "invalid_or_revoked_token"
    elif "account" in low and "api" in low and any(x in low for x in ("disabled", "denied", "forbid", "not allowed")):
        info["reason"] = "account_api_access_denied"
    elif any(x in low for x in ("permission", "scope", "not allowed", "forbidden", "access denied")):
        info["reason"] = "permission_or_scope_denied"
    return info

def request(path, token, read_body=True, data=None, headers=None, timeout=12):
    hdr = {"Accept": "application/json", "Authorization": "Bearer " + token, "User-Agent": "VivoAPK/1.0"}
    if headers:
        hdr.update(headers)
    req = urllib.request.Request(API + path, headers=hdr, data=data)
    try:
        with opener.open(req, timeout=timeout) as res:
            body = res.read(65537) if read_body else b""
            require(len(body) <= 65536, "response_limit")
            return res.status, res.headers.get_content_type(), body
    except urllib.error.HTTPError as e:
        body = e.read(65537)
        kind = e.headers.get_content_type() if e.headers else ""
        code = e.code
        e.close()
        require(len(body) <= 65536, "response_limit")
        return code, kind, body

def token_probe(token):
    synthetic = "vivoapk-scope-probe-" + secrets.token_hex(16)
    path = "/v1/subscriptions/by-username?" + urllib.parse.urlencode({"username": synthetic})
    sub_code, sub_kind, sub_body = request(path, token)
    sub = {
        "http_status": sub_code,
        "json_content_type": sub_kind == "application/json",
        "authorized_negative_lookup": sub_code == 404 and sub_kind == "application/json",
    }
    if sub_code == 403:
        sub.update(classify_error(sub_body))
    list_code, list_kind, list_body = request("/v1/subscriptions?page=1&per_page=1", token)
    listing = {"http_status": list_code, "json_content_type": list_kind == "application/json"}
    if list_code == 403:
        listing.update(classify_error(list_body))
    user_code, user_kind, user_body = request("/v1/user", token)
    user = {"http_status": user_code, "json_content_type": user_kind == "application/json", "gate": False}
    if user_code == 403:
        user.update(classify_error(user_body))
    return {"subscription_by_username": sub, "subscription_list_diagnostic": listing, "user_diagnostic_only": user}

def listener_absent():
    p = run("ss", "-H", "-ltn", "sport = :18096")
    return p.returncode == 0 and not p.stdout.strip()

def unit_inactive():
    return run("systemctl", "is-active", UNIT).stdout.strip() == "inactive"

try:
    require(os.geteuid() == 0, "root_required")
    raw = sys.stdin.buffer.read(4097)
    require(0 < len(raw) <= 4096, "new_token_length")
    new_token = raw.decode("ascii")
    require(re.fullmatch(r"[A-Za-z0-9._~|+/=-]+", new_token) is not None, "new_token_format")
    old_token = read_env_value(OLD_ENV, "MEGA_OTT_API_TOKEN")
    if old_token:
        require(re.fullmatch(r"[A-Za-z0-9._~|+/=-]{1,4096}", old_token) is not None, "historical_token_format")
    require(ROOT.resolve() == ROOT and ROOT.is_dir(), "project_directory")
    receipt = json.loads((ROOT / "ACCEPTANCE_RELEASE.json").read_text())
    require(receipt.get("candidate_sha") == SHA and receipt.get("binary_sha256") == BIN_SHA and receipt.get("status") == "installed-private-inactive", "receipt_mismatch")
    require(digest(ROOT / "connector/vivoapk") == BIN_SHA, "binary_mismatch")
    v = dict(x.split("=", 1) for x in checked("systemctl", "show", UNIT, "-p", "LoadState", "-p", "ActiveState", "-p", "FragmentPath", "-p", "DropInPaths", label="unit_check").splitlines() if "=" in x)
    require(v.get("LoadState") == "loaded" and v.get("ActiveState") == "inactive" and v.get("FragmentPath") == "/etc/systemd/system/" + UNIT and not v.get("DropInPaths"), "unexpected_unit")
    require(run("systemctl", "is-enabled", UNIT).stdout.strip() == "disabled", "unit_not_disabled")
    require(listener_absent(), "local_port_in_use")
    require(not os.path.lexists(CONF), "private_configuration_exists_no_overwrite")
    require(all(run("systemctl", "is-active", s).returncode == 0 for s in ("nginx.service", "postgresql.service")), "shared_services_unavailable")
    r["stage"] = "subscription_scope_validation"
    r["historical_token_present_on_vps"] = bool(old_token)
    r["probes"] = {"new": token_probe(new_token)}
    old_ok = False
    if old_token:
        r["tokens_same"] = secrets.compare_digest(new_token, old_token)
        r["probes"]["historical"] = token_probe(old_token)
        old_ok = r["probes"]["historical"]["subscription_by_username"]["authorized_negative_lookup"]
    new_ok = r["probes"]["new"]["subscription_by_username"]["authorized_negative_lookup"]
    r["subscription_gate"] = "new_authorized" if new_ok else ("historical_only" if old_ok else "new_denied")
    require(new_ok, "new_subscription_read_not_verified")
    r["stage"] = "provision_private_config"
    if not os.path.lexists(CONF.parent):
        CONF.parent.mkdir(mode=0o700)
        created_dir = True
    else:
        s = CONF.parent.lstat()
        require(stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and stat.S_IMODE(s.st_mode) == 0o700 and CONF.parent.resolve() == CONF.parent, "private_directory_permissions")
    fd = os.open(CONF, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    created = True
    with os.fdopen(fd, "w") as f:
        f.write("MEGA_OTT_API_BASE=" + API + "\n")
        f.write("MEGA_OTT_API_TOKEN=" + new_token + "\n")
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
            req = urllib.request.Request(LOCAL + "/System/Info/Public", headers={"Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=1) as res:
                body = res.read(65537)
                require(len(body) <= 65536, "local_response_limit")
                info = json.loads(body)
                ready = res.status == 200 and info.get("ServerName") == "VivoAPK" and info.get("LocalAddress") == "https://serveriptv.duckdns.org"
                if ready:
                    break
        except (OSError, ValueError):
            pass
        time.sleep(0.3)
    r["native_discovery"] = ready
    require(ready, "native_discovery_failed")
    sockets = checked("ss", "-H", "-ltn", "sport = :18096", label="listener_check").splitlines()
    require(len(sockets) == 1 and sockets[0].split()[3] == "127.0.0.1:18096", "nonprivate_listener")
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
    print("VIVOAPK_SUBSCRIPTION_SCOPE_RESULT=" + json.dumps(r, separators=(",", ":"), sort_keys=True), flush=True)
raise SystemExit(0 if r["pass"] else 1)
