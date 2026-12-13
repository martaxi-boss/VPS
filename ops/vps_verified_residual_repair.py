#!/usr/bin/env python3
"""Exact-snapshot maintenance, never a generic deploy or recursive deletion.

The existing installed bot must retain its live configuration and process.
No secret, private content, raw Git diff, or environment value is reported.
Legacy directories are moved intact to the existing private infrastructure
archive only when the audited consumer checks, filesystem and mount gates
allow. The installed global PM2 package is not a cache or migration folder.
"""
import ast
import fcntl
import hmac
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import ctypes
import errno

import vps_legacy_path_inventory as inv

BOT = Path("/srv/projects/iptvpn-bot")
BOT_OLD = "6d26ea34a5843dae1e3d48e276ad05b54f614d1b"
BOT_MAIN = "a5b4861af910e92763ab435cf8812cb856d4d700"
BOT_UNIT = "pm2-iptvpn-bot.service"
ARCHIVE = Path("/srv/projects/VPS/archive")
ARCHIVE_TARGET = ARCHIVE / "legacy-paths-20261213"
OLD_DIRS = ("/root/migration-preserved", "/root/migration-20260923", "/home/ubuntu/.pm2")
EXPECTED_DIR_COUNTS = {"/root/migration-preserved": 1, "/root/migration-20260923": 7,
                       "/home/ubuntu/.pm2": 8}
SOURCE_NAMES = {".gitignore", ".env.example", "main.py", "ecosystem.config.js",
                "start.sh", "stop.sh", "requirements.txt", "fix_canal.py",
                "fix_grupo.py", "galeria_paises.json", "republish_pub1_grupo.py",
                "start_idiomas.json", "testar_agora.py", "testar_post.py",
                "traducoes.json", "deploy/systemd/pm2-iptvpn-bot.service",
                "docs/VPS_INSTALLATION.md", "scripts/home-cleanup.sh",
                "scripts/pm2-start-all.sh"}
EXPECTED_CHANGES = {".gitignore", "ecosystem.config.js", "start.sh", "stop.sh",
                    "scripts/home-cleanup.sh", "scripts/pm2-start-all.sh"}
REPAIR_NAMES = {".gitignore", "main.py", "deploy/systemd/pm2-iptvpn-bot.service",
                "docs/VPS_INSTALLATION.md"}


class Blocked(RuntimeError):
    pass


def require(condition, reason):
    if not condition:
        raise Blocked(reason)


def run(args, check=True, **kwargs):
    p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                       check=False, timeout=60, **kwargs)
    if check and p.returncode:
        raise Blocked("command_failed")
    return p


def git(*args, check=True):
    return run(["git", "-c", "safe.directory=" + str(BOT), "-C", str(BOT), *args],
               check=check)


def git_text(*args):
    return git(*args).stdout.decode("ascii").strip()


def active(unit):
    return run(["systemctl", "is-active", "--quiet", unit], check=False).returncode == 0


def pid(unit):
    v = run(["systemctl", "show", unit, "-p", "MainPID", "--value"]).stdout.strip()
    require(v.isdigit() and int(v) > 0, "missing_service_pid")
    return v


def token_assignment(tree):
    found = [n for n in tree.body if isinstance(n, ast.AnnAssign)
             and isinstance(n.target, ast.Name) and n.target.id == "TOKEN_DO_BOT"]
    require(len(found) == 1, "unexpected_token_assignment")
    return found[0]


def credential_equivalence(before, after):
    """Return old secret and env key in memory only, after exact AST equivalence."""
    old, new = ast.parse(before), ast.parse(after)
    a, b = token_assignment(old), token_assignment(new)
    require(isinstance(a.value, ast.Constant) and isinstance(a.value.value, str)
            and bool(a.value.value), "unexpected_old_token_form")
    v = b.value
    require(isinstance(v, ast.Call) and isinstance(v.func, ast.Attribute)
            and v.func.attr == "strip" and not v.args and not v.keywords,
            "unexpected_new_token_form")
    c = v.func.value
    require(isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute)
            and c.func.attr == "get" and isinstance(c.func.value, ast.Attribute)
            and c.func.value.attr == "environ" and isinstance(c.func.value.value, ast.Name)
            and c.func.value.value.id == "os" and len(c.args) == 2 and not c.keywords
            and isinstance(c.args[0], ast.Constant) and isinstance(c.args[0].value, str)
            and isinstance(c.args[1], ast.Constant) and c.args[1].value == "",
            "unexpected_new_environment_binding")
    secret, key = a.value.value, c.args[0].value
    require(key.isidentifier(), "invalid_env_key")
    a.value = ast.Constant(value=None)
    b.value = ast.Constant(value=None)
    imports = [n for n in new.body if isinstance(n, ast.Import)
               and len(n.names) == 1 and n.names[0].name == "os" and n.names[0].asname is None]
    require(len(imports) == 1, "unexpected_os_import")
    new.body.remove(imports[0])
    require(ast.dump(old, include_attributes=False) == ast.dump(new, include_attributes=False),
            "unrelated_python_changes")
    return secret.encode(), key.encode()


def live_env_matches(secret, key):
    """Only boolean result and candidate count; never print env values."""
    candidates = []
    for proc in Path("/proc").iterdir():
        if not proc.name.isdecimal():
            continue
        try:
            cwd = Path(os.readlink(proc / "cwd"))
            if cwd != BOT and BOT not in cwd.parents:
                continue
            args = (proc / "cmdline").read_bytes().split(b"\0")
            if not any(a == b"main.py" or a.endswith(b"/iptvpn-bot/main.py") for a in args):
                continue
            env = (proc / "environ").read_bytes().split(b"\0")
            vals = [v[len(key)+1:] for v in env if v.startswith(key + b"=")]
            candidates.append(len(vals) == 1 and hmac.compare_digest(vals[0].strip(), secret))
        except (FileNotFoundError, ProcessLookupError, PermissionError, OSError):
            continue
    return len(candidates), bool(candidates) and all(candidates)


def tracked_tree(sha):
    out = {}
    for entry in git("ls-tree", "-r", "-z", sha).stdout.split(b"\0"):
        if not entry:
            continue
        meta, raw = entry.split(b"\t", 1)
        mode, typ, obj = meta.split(b" ")
        name = os.fsdecode(raw)
        require(name in SOURCE_NAMES and typ == b"blob" and mode in (b"100644", b"100755"),
                "unexpected_tracked_path")
        out[name] = (mode, obj)
    return out


def blob(name, sha):
    return git("show", sha + ":" + name).stdout


def identity(name, item):
    p = BOT / name
    if not p.is_file() or p.is_symlink() or p.resolve() != p:
        return False
    mode, obj = item
    got = git("hash-object", "--no-filters", "--", name).stdout.strip()
    return got == obj and bool(p.stat().st_mode & 0o111) == (mode == b"100755")


def ignore_patterns(data):
    return {line for line in data.splitlines() if line.strip() and not line.startswith(b"#")}


def write_exact(path, data, mode, owner):
    require(path.parent.resolve() == path.parent and not path.is_symlink(),
            "unsafe_target_path")
    fd, tmp = tempfile.mkstemp(prefix=".verified-source-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
            os.fchown(file.fileno(), *owner)
            os.fchmod(file.fileno(), mode)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def align_bot():
    if not BOT.is_dir() or BOT.resolve() != BOT or (BOT / ".git").is_symlink():
        raise Blocked("bot_root_unavailable")
    require(active(BOT_UNIT), "bot_service_inactive")
    service_pid = pid(BOT_UNIT)
    require(git_text("rev-parse", "refs/remotes/origin/main") == BOT_MAIN,
            "cached_main_changed")
    current = git_text("rev-parse", "HEAD")
    if current == BOT_MAIN and git_text("symbolic-ref", "-q", "HEAD") == "refs/heads/main":
        require(not git("diff", "--quiet", check=False).returncode
                and not git("diff", "--cached", "--quiet", check=False).returncode, "dirty_aligned_bot")
        return {"status": "ALREADY_ALIGNED"}
    require(current == BOT_OLD, "unexpected_bot_head")
    old_ref = git_text("symbolic-ref", "-q", "HEAD")
    require(old_ref == "refs/heads/security/iptvpn-bot-secret-vault-001", "unexpected_bot_branch")
    require(git("diff", "--cached", "--quiet", check=False).returncode == 0, "staged_changes")
    require(git("worktree", "list", "--porcelain").stdout.count(b"worktree ") == 1,
            "multiple_worktrees")
    changed = {os.fsdecode(n) for n in git("diff", "--name-only", "-z", "HEAD", "--").stdout.split(b"\0") if n}
    require(changed == EXPECTED_CHANGES, "unexpected_local_changes")
    old, target = tracked_tree(BOT_OLD), tracked_tree(BOT_MAIN)
    require(all(not os.path.lexists(BOT / n) for n in old.keys() - target.keys()),
            "retired_scripts_still_present")
    mismatch = {n for n, item in target.items() if not identity(n, item)}
    require(mismatch == REPAIR_NAMES, "unexpected_main_tree_mismatches")
    require(identity("main.py", old["main.py"]), "local_python_differs_from_old_commit")
    require(ignore_patterns((BOT / ".gitignore").read_bytes()).issubset(
            ignore_patterns(blob(".gitignore", BOT_MAIN))), "local_ignore_rules_not_in_main")
    require(not any(os.path.lexists(BOT / n) for n in REPAIR_NAMES - {".gitignore", "main.py"}),
            "new_file_collision")
    secret, key = credential_equivalence((BOT / "main.py").read_bytes(),
                                         blob("main.py", BOT_MAIN))
    count, matches = live_env_matches(secret, key)
    require(matches, "live_private_configuration_not_equivalent")
    del secret, key
    unit = Path("/etc/systemd/system/" + BOT_UNIT)
    require(unit.is_file() and unit.read_bytes() == blob("deploy/systemd/" + BOT_UNIT, BOT_MAIN),
            "installed_unit_differs_from_target")
    local = git("rev-parse", "--verify", "refs/heads/main", check=False)
    local_sha = local.stdout.decode("ascii").strip() if local.returncode == 0 else None
    if local_sha and local_sha != BOT_MAIN:
        require(git("merge-base", "--is-ancestor", local_sha, BOT_MAIN, check=False).returncode == 0,
                "local_main_not_ancestor")
    # Keep only an in-memory rollback of two known existing source files.
    # The previous code also remains at its original private Git commit.
    saved = {}
    created = []
    created_dirs = []
    main_updated = False
    index_updated = False
    try:
        for name in sorted(REPAIR_NAMES):
            p = BOT / name
            if p.exists():
                s = p.stat()
                saved[name] = (p.read_bytes(), stat.S_IMODE(s.st_mode), (s.st_uid, s.st_gid))
                owner = (s.st_uid, s.st_gid)
                mode = stat.S_IMODE(s.st_mode)
            else:
                root_stat = BOT.stat()
                owner = (root_stat.st_uid, root_stat.st_gid)
                mode = 0o755 if target[name][0] == b"100755" else 0o644
                missing = []
                parent = p.parent
                while not parent.exists() and parent != BOT:
                    missing.append(parent)
                    parent = parent.parent
                require(parent.resolve() == parent and parent.is_dir(), "unsafe_parent")
                for d in reversed(missing):
                    d.mkdir(mode=0o755)
                    os.chown(d, *owner)
                    created_dirs.append(d)
                created.append(p)
            write_exact(p, blob(name, BOT_MAIN), mode, owner)
        require(all(identity(n, item) for n, item in target.items()), "target_tree_not_equal")
        require(pid(BOT_UNIT) == service_pid and active(BOT_UNIT), "bot_runtime_changed")
        if local_sha != BOT_MAIN:
            git("update-ref", "refs/heads/main", BOT_MAIN, local_sha or "0"*40)
            main_updated = True
        git("read-tree", "--reset", BOT_MAIN)
        index_updated = True
        git("symbolic-ref", "HEAD", "refs/heads/main")
        require(git_text("rev-parse", "HEAD") == BOT_MAIN
                and git("diff", "--quiet", check=False).returncode == 0
                and git("diff", "--cached", "--quiet", check=False).returncode == 0,
                "git_readback_failed")
        require(pid(BOT_UNIT) == service_pid and active(BOT_UNIT), "bot_runtime_changed_after")
        return {"status": "ALIGNED", "head": BOT_MAIN, "tracked_clean": True,
                "same_service_pid": True, "private_env_equivalent": True,
                "python_processes_verified": count, "changed_source_files": len(REPAIR_NAMES)}
    except Exception:
        if index_updated:
            git("symbolic-ref", "HEAD", old_ref)
            git("read-tree", "--reset", BOT_OLD)
        if main_updated:
            if local_sha:
                git("update-ref", "refs/heads/main", local_sha, BOT_MAIN)
            else:
                git("update-ref", "-d", "refs/heads/main", BOT_MAIN)
        for name, (data, mode, owner) in saved.items():
            write_exact(BOT / name, data, mode, owner)
        for p in created:
            if p.is_file() and not p.is_symlink():
                p.unlink()
        for d in reversed(created_dirs):
            if d.is_dir() and not any(d.iterdir()):
                d.rmdir()
        raise


def rename_noreplace(source, dest):
    libc = ctypes.CDLL(None, use_errno=True)
    fn = getattr(libc, "renameat2", None)
    require(fn is not None, "atomic_rename_unavailable")
    fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    fn.restype = ctypes.c_int
    if fn(-100, os.fsencode(source), -100, os.fsencode(dest), 1):
        err = ctypes.get_errno()
        raise Blocked("archive_collision" if err in (errno.EEXIST, errno.ENOTEMPTY)
                      else "atomic_archive_move_failed")


def archive_legacy(report):
    result = {}
    errors = report["scan_errors"]
    if any(errors.values()):
        return {"status": "BLOCKED_INCOMPLETE_CONSUMER_SCAN"}
    if not ARCHIVE.is_dir() or ARCHIVE.resolve() != ARCHIVE:
        return {"status": "BLOCKED_ARCHIVE_ROOT_ABSENT"}
    # Existing infrastructure archive must be root-owned and non-writable
    # by group/others. Never create an archive in an unknown shared location.
    a = ARCHIVE.stat()
    if a.st_uid != 0 or a.st_mode & 0o022:
        return {"status": "BLOCKED_ARCHIVE_OWNERSHIP"}
    if not ARCHIVE_TARGET.exists():
        ARCHIVE_TARGET.mkdir(mode=0o700)
    require(ARCHIVE_TARGET.resolve() == ARCHIVE_TARGET
            and ARCHIVE_TARGET.stat().st_uid == 0
            and not ARCHIVE_TARGET.stat().st_mode & 0o077, "unsafe_archive_target")
    units = ("ssh", "nginx", "postgresql", "lowcost-europa.service",
             "pm2-iptvpn-bot.service", "pm2-telegram-robot-leads.service")
    require(all(active(u) for u in units), "protected_service_inactive")
    before = {u: pid(u) for u in units}
    mounts = run(["findmnt", "-rn", "-o", "TARGET"]).stdout.decode().splitlines()
    for raw in OLD_DIRS:
        p = Path(raw)
        dest = ARCHIVE_TARGET / ("ubuntu-pm2" if raw.endswith("/.pm2") else p.name)
        state = report["paths"][raw]
        if state["state"] == "absent":
            result[raw] = "ALREADY_ABSENT"
            continue
        if (state["state"] != "physical_directory" or any(
                state[k] for k in ("config_hits", "source_hits", "process_hits"))
                or p.resolve() != p or os.path.ismount(p)
                or any(m == raw or m.startswith(raw + "/") for m in mounts)
                or p.stat().st_dev != ARCHIVE_TARGET.stat().st_dev
                or sum(1 for _ in p.iterdir()) != EXPECTED_DIR_COUNTS[raw]
                or os.path.lexists(dest)):
            result[raw] = "PRESERVED_GUARD"
            continue
        # A second live consumer check immediately before the move.
        fresh = inv.inspect()
        if any(fresh["scan_errors"].values()) or any(
                fresh["paths"][raw][k] for k in ("config_hits", "source_hits", "process_hits")):
            result[raw] = "PRESERVED_LIVE_REFERENCE"
            continue
        old = p.stat()
        rename_noreplace(p, dest)
        try:
            require(not os.path.lexists(p) and dest.stat().st_ino == old.st_ino
                    and dest.stat().st_dev == old.st_dev, "archive_readback_failed")
            require(all(active(u) and pid(u) == before[u] for u in units),
                    "protected_service_changed")
            result[raw] = "ARCHIVED_INTACT"
        except Exception:
            rename_noreplace(dest, p)
            raise
    return {"status": "COMPLETE", "directories": result,
            "global_pm2_package": "PRESERVED_INSTALLED_DEPENDENCY"}


def main():
    require(os.geteuid() == 0, "root_required")
    # Only one owner-approved maintenance process at a time.
    fd = os.open("/run/lock/vps-verified-residual-repair.lock",
                 os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        result = {}
        try:
            result["bot"] = align_bot()
        except Blocked as e:
            result["bot"] = {"status": "BLOCKED", "reason": str(e)}
        except Exception:
            result["bot"] = {"status": "BLOCKED", "reason": "unexpected_error"}
        try:
            result["legacy"] = archive_legacy(inv.inspect())
        except Blocked as e:
            result["legacy"] = {"status": "BLOCKED", "reason": str(e)}
        except Exception:
            result["legacy"] = {"status": "BLOCKED", "reason": "unexpected_error"}
        print("VPS_VERIFIED_RESIDUAL_REPAIR=" + json.dumps(result, sort_keys=True), flush=True)
    finally:
        os.close(fd)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        print("VPS_VERIFIED_RESIDUAL_REPAIR=BLOCKED_PRECONDITION", flush=True)
        raise SystemExit(2)
