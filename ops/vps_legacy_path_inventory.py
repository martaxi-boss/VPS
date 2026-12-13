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
    "rea/one-skill-bridge-20261023",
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


def focused_inventory():
    """No payloads or credentials leave the host; compare known paths only."""
    base = Path("/srv/projects/iptvpn-bot")
    g = ["git", "--no-optional-locks", "-c", "safe.directory=" + str(base), "-C", str(base)]
    expected = "d19cfb532ec61071f3548be69612514bd3651c40"
    rc, origin = command(g + ["rev-parse", "--verify", "refs/remotes/origin/main"])
    bot = {"cached_main_matches_reviewed": not rc and origin.decode().strip() == expected}
    # Restrict output to known tracked source names and equality booleans.
    permitted = {".gitignore", ".env.example", "main.py", "ecosystem.config.js",
                 "start.sh", "stop.sh", "requirements.txt", "fix_canal.py",
                 "fix_grupo.py", "galeria_paises.json", "republish_pub1_grupo.py",
                 "start_idiomas.json", "testar_agora.py", "testar_post.py",
                 "traducoes.json", "deploy/systemd/pm2-iptvpn-bot.service",
                 "docs/VPS_INSTALLATION.md", "scripts/home-cleanup.sh",
                 "scripts/pm2-start-all.sh", ".github/workflows/source-ci.yml",
                 ".github/scripts/branch-hygiene.py", ".github/scripts/test-branch-hygiene.py"}
    code, raw = command(g + ["diff", "--name-only", "-z", "HEAD", "--"])
    staged, _ = command(g + ["diff", "--cached", "--quiet"])
    bot["diff_readable"] = code == 0
    bot["has_staged_changes"] = staged != 0
    names = [os.fsdecode(n) for n in raw.split(b"\0") if n]
    bot["known_changed_files"] = []
    bot["other_changed_files"] = sum(n not in permitted for n in names)
    for n in names:
        if n not in permitted:
            continue
        p = base / n
        row = {"path": n, "exists": p.is_file() and not p.is_symlink()}
        if row["exists"] and bot["cached_main_matches_reviewed"]:
            # Compare Git blob identities locally; no hash or file content emitted.
            c1, actual = command(g + ["hash-object", "--no-filters", "--", n])
            c2, target = command(g + ["rev-parse", expected + ":" + n])
            row["matches_main_bytes"] = c1 == 0 and c2 == 0 and actual == target
        bot["known_changed_files"].append(row)
    # Check all tracked main paths against the working files; never fetch or
    # run any of the bot's code. This is conservative (raw bytes, no filters).
    c, raw = command(g + ["ls-tree", "-r", "-z", expected])
    mismatches = []
    if c == 0 and bot["cached_main_matches_reviewed"]:
        for item in raw.split(b"\0"):
            if not item:
                continue
            meta, name = item.split(b"\t", 1)
            mode, typ, sha = meta.split(b" ")
            name = os.fsdecode(name)
            p = base / name
            if name not in permitted or typ != b"blob" or not p.is_file() or p.is_symlink():
                mismatches.append(name if name in permitted else "other")
                continue
            code, actual = command(g + ["hash-object", "--no-filters", "--", name])
            executable = bool(p.stat().st_mode & 0o111)
            if code or actual.strip() != sha or executable != (mode == b"100755"):
                mismatches.append(name)
        bot["main_tree_mismatch_paths"] = sorted(set(mismatches))
    else:
        bot["main_tree_mismatch_paths"] = ["not_verified"]

    rea_root = Path("/srv/projects/Engenheira-reversa")
    rea = {}
    for rel in ("runtime/bin/rea-mcp", "original/scripts/rea.mjs", "runtime",
                "original", "runtime/vendors/providers"):
        p = rea_root / rel
        rea[rel] = {"state": path_state(p), "executable": p.is_file() and os.access(p, os.X_OK)}
    dirs = {}
    for raw in ("/home/ubuntu/.pm2", "/usr/lib/node_modules/pm2",
                "/root/migration-preserved", "/root/migration-20260923"):
        p = Path(raw)
        row = {"state": path_state(p)}
        if row["state"] == "physical_directory":
            s = p.stat()
            row["uid"] = s.st_uid
            row["gid"] = s.st_gid
            row["is_mount"] = os.path.ismount(p)
            row["immediate_entries"] = sum(1 for _ in p.iterdir())
            # Contents are never printed; nonempty directories need retention review.
            row["empty"] = row["immediate_entries"] == 0
        dirs[raw] = row
    return {"bot": bot, "rea": rea, "legacy_dirs": dirs}


if __name__ == "__main__":
    if os.geteuid() != 0:
        raise SystemExit("VPS_INVENTORY_REQUIRES_ROOT")
    result = inspect()
    result["focused"] = focused_inventory()
    # Do not retire a still-installed or ambiguous standalone REA engine.
    rea_paths = ("/srv/projects/Engenheira-reversa",
                 "/srv/projects/REA-Trial",
                 "/home/ubuntu/rea-final-runtime",
                 "/home/ubuntu/rea-original-upstream-680",
                 "/opt/rea-reversa")
    if any(path_state(Path(p)) != "absent" for p in rea_paths):
        result["held_refs"] = sorted(set(result["held_refs"]) |
                                     {"rea/one-skill-bridge-20261023"})
    print(json.dumps(result, sort_keys=True))
