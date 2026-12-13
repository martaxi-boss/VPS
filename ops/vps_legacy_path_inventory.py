#!/usr/bin/env python3
"""Read-only inventory of known historical paths and local branch consumers.

Only names, counts, service states and commit IDs are emitted. Never print
config contents, process arguments, environment values, remote URLs or secrets.
A zero hit count is limited to the inspected sources, not proof of no external
consumer. No paths, packages, files, refs or services are modified.
"""
import json
import os
from pathlib import Path
import re
import stat
import subprocess

ALIASES = [
    "/opt/telegram-robot-leads",
    "/opt/hopper",
    "/home/ubuntu/rea-original-upstream-680",
    "/home/ubuntu/rea-final-runtime",
    "/home/ubuntu/rea-original-upstream-680-evidence",
    "/etc/lowcost-europa",
    "/root/iptvpn_bot",
    "/etc/iptvpn-bot",
    "/root/project-secrets/iptvpn_bot",
    "/etc/pink-vpn",
    "/var/lib/pink-vpn",
    "/srv/fadego-staging",
    "/root/.pm2",
    "/home/ubuntu/.pm2",
    "/usr/lib/node_modules/pm2",
    "/home/ubuntu/telegram-leads-venv",
    "/opt/.telegram-leads-previous-08ffc99ae8b1",
    "/opt/telegram-leads-optin",
    "/root/migration-preserved",
    "/root/migration-20260923"
]
REVIEWED = [
    "recovery/codex-dual-git-cause-120",
    "recovery/codex-dual-smoke-no-bytecode-120",
    "recovery/codex-dual-smoke-readonly-diagnosis-120",
    "recovery/codex-publish-write-preflight-134",
    "release/pink-signing-readiness-20261016",
    "release/ruflo-direct-ops-20261108",
    "security/pin-vps-ssh-host-key",
    "vault/pink-iptv-signing-custody-20261016"
]
CONFIG_ROOTS = (
    "/etc/systemd/system", "/usr/lib/systemd/system", "/etc/nginx",
    "/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/etc/cron.weekly",
    "/etc/cron.monthly", "/var/spool/cron/crontabs", "/etc/profile.d",
    "/usr/local/bin", "/usr/local/sbin",
)
CONFIG_FILES = (
    "/etc/crontab", "/etc/environment", "/etc/profile", "/root/.bashrc",
    "/home/ubuntu/.bashrc", "/root/.profile", "/home/ubuntu/.profile",
)
ROOTS = ("/srv/projects", "/opt", "/srv", "/var/www", "/home/ubuntu", "/root")
MAX_FILE = 2_000_000
MAX_FILES = 24000
HEX = re.compile(r"[0-9a-f]{40,64}\Z")


def command(args, timeout=30):
    p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                       timeout=timeout, check=False)
    return p.returncode, p.stdout


def path_state(path):
    try:
        s = path.lstat()
    except FileNotFoundError:
        return "absent"
    if stat.S_ISLNK(s.st_mode):
        try:
            path.stat()
        except FileNotFoundError:
            return "dangling_symlink"
        except OSError:
            return "symlink_target_unknown"
        return "live_symlink"
    if stat.S_ISDIR(s.st_mode):
        return "physical_directory"
    if stat.S_ISREG(s.st_mode):
        return "physical_file"
    return "other"


def matched(data, name):
    # Avoid counting prefixes of unrelated sibling path/branch names.
    pattern = re.escape(name.encode()) + rb"(?=$|[^A-Za-z0-9_.-])"
    return re.search(pattern, data) is not None


def inspect():
    paths = {p: {"state": path_state(Path(p)), "config_hits": 0,
                 "source_hits": 0, "process_hits": 0} for p in ALIASES}
    errors = {"files_unreadable": 0, "files_oversized": 0, "file_budget_hit": 0,
              "process_unreadable": 0, "git_unreadable": 0}
    held = set()
    seen = set()
    scanned = 0

    def scan_bytes(data, kind):
        if not data:
            return
        for name, info in paths.items():
            if matched(data, name):
                info[kind + "_hits"] += 1
        for name in REVIEWED:
            if matched(data, name):
                held.add(name)

    def scan_file(path, kind):
        nonlocal scanned
        try:
            s = path.stat()
            if not stat.S_ISREG(s.st_mode):
                return
            identity = (s.st_dev, s.st_ino, kind)
            if identity in seen:
                return
            if scanned >= MAX_FILES:
                errors["file_budget_hit"] = 1
                return
            seen.add(identity)
            if s.st_size > MAX_FILE:
                errors["files_oversized"] += 1
                return
            with path.open("rb") as file:
                data = file.read(MAX_FILE + 1)
            scanned += 1
            if len(data) > MAX_FILE:
                errors["files_oversized"] += 1
                return
            if b"\0" in data[:4096] and kind != "process":
                return
            scan_bytes(data, kind)
        except FileNotFoundError:
            return
        except (OSError, ValueError):
            errors["files_unreadable"] += 1

    def walk_error(exc):
        errors["files_unreadable"] += 1

    for raw in CONFIG_ROOTS:
        root = Path(raw)
        if not root.is_dir():
            continue
        for directory, _, filenames in os.walk(root, followlinks=False,
                                                onerror=walk_error):
            for name in filenames:
                scan_file(Path(directory) / name, "config")
    for raw in CONFIG_FILES:
        scan_file(Path(raw), "config")

    # Read live process reference data only in memory. Report counts only.
    for proc in Path("/proc").iterdir():
        if not proc.name.isdecimal():
            continue
        try:
            for name in ("cmdline", "environ"):
                with (proc / name).open("rb") as file:
                    scan_bytes(file.read(MAX_FILE), "process")
            for name in ("cwd", "exe", "root"):
                try:
                    scan_bytes(os.fsencode(os.readlink(proc / name)), "process")
                except FileNotFoundError:
                    pass
            for fd in (proc / "fd").iterdir():
                try:
                    scan_bytes(os.fsencode(os.readlink(fd)), "process")
                except FileNotFoundError:
                    pass
        except (FileNotFoundError, ProcessLookupError):
            continue
        except (OSError, ValueError):
            errors["process_unreadable"] += 1

    # Compare local checkout identities without fetching, writing or printing
    # configured remote URLs. Only scan actual repo roots, never archives.
    checkouts = []
    visited = set()
    for raw in ROOTS:
        root = Path(raw)
        if not root.is_dir():
            continue
        for path in root.iterdir():
            if path.is_symlink() or not path.is_dir() or not (path / ".git").exists():
                continue
            if path in visited:
                continue
            visited.add(path)
            g = ["git", "--no-optional-locks", "-c", "safe.directory=" + str(path),
                 "-C", str(path)]
            try:
                code, top = command(g + ["rev-parse", "--show-toplevel"])
                if code or Path(os.fsdecode(top.strip())) != path:
                    errors["git_unreadable"] += 1
                    continue
                rc, head = command(g + ["rev-parse", "HEAD"])
                _, symbolic = command(g + ["symbolic-ref", "--short", "-q", "HEAD"])
                _, remote = command(g + ["config", "--get", "remote.origin.url"])
                _, worktrees = command(g + ["worktree", "list", "--porcelain"])
                _, tracking = command(g + ["config", "--get-regexp", r"^branch\..*\.merge$"])
                _, refs = command(g + ["for-each-ref", "--format=%(refname)",
                                       "refs/heads/"])
                scan_bytes(symbolic + worktrees + tracking + refs, "config")
                _, dirty = command(g + ["status", "--porcelain=v1", "--untracked-files=no"])
                _, origin = command(g + ["rev-parse", "--verify", "refs/remotes/origin/main"])
                remote_name = re.search(rb"martaxi-boss/([A-Za-z0-9_.-]+?)(?:\.git)?/?$",
                                        remote.strip())
                sha = head.decode("ascii", "ignore").strip()
                origin_sha = origin.decode("ascii", "ignore").strip()
                checkouts.append({
                    "root": str(path),
                    "repo": remote_name.group(1).decode() if remote_name else "other_or_unknown",
                    "head": sha if not rc and HEX.fullmatch(sha) else None,
                    "cached_origin_main": origin_sha if HEX.fullmatch(origin_sha) else None,
                    "tracked_changes": len(dirty.splitlines()),
                    "branch": symbolic.decode("utf-8", "replace").strip() or "detached",
                })
                code, names = command(g + ["ls-files", "-z"])
                if code:
                    errors["git_unreadable"] += 1
                    continue
                for item in names.split(b"\0"):
                    if not item:
                        continue
                    rel = Path(os.fsdecode(item))
                    if (rel.is_absolute() or ".." in rel.parts
                            or any(p in {"archive", "archives", "evidence", "tests", "docs"}
                                   for p in rel.parts)
                            or rel.suffix.lower() in {".md", ".png", ".jpg", ".jpeg", ".pdf",
                                                      ".zip", ".apk", ".aar", ".jar"}):
                        continue
                    scan_file(path / rel, "source")
            except (OSError, subprocess.SubprocessError, ValueError):
                errors["git_unreadable"] += 1

    services = {}
    for unit in ("ssh", "nginx", "postgresql", "lowcost-europa.service",
                 "lowcost-europa-cavitation-availability.timer", "pink-iptv-backend.service",
                 "pink-vpn.service", "fadego-staging.service", "pm2-iptvpn-bot.service",
                 "pm2-telegram-robot-leads.service"):
        _, value = command(["systemctl", "is-active", unit])
        value = value.decode("ascii", "ignore").strip()
        services[unit] = value if value in ("active", "inactive", "failed", "activating",
                                           "deactivating", "unknown") else "unknown"
    code, _ = command(["nginx", "-t"])
    return {"paths": paths, "held_refs": sorted(held), "checkouts": checkouts,
            "scan_errors": errors, "files_scanned": scanned, "services": services,
            "nginx_config_ok": code == 0, "mode": "read_only"}


if __name__ == "__main__":
    if os.geteuid() != 0:
        raise SystemExit("VPS_INVENTORY_REQUIRES_ROOT")
    print(json.dumps(inspect(), sort_keys=True))
