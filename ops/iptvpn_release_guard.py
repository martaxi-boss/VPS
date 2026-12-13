#!/usr/bin/env python3
"""Local approval gate for the existing IPTV VPN Bot systemd service.

The protected infrastructure repository approves one exact source revision.
No source/config/credential values, private runtime state or file contents are
printed. Checks use local Git objects and tracked bytes; no network on startup.
This is not a GitHub branch ruleset, nor a sandbox against privileged operators.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

ROOT = Path("/srv/projects/iptvpn-bot")
UNIT = "pm2-iptvpn-bot.service"
UNIT_FILE = Path("/etc/systemd/system") / UNIT
HELPER = Path("/usr/local/libexec/iptvpn-bot-release-guard.py")
DROPIN = UNIT_FILE.with_name(UNIT + ".d") / "10-approved-release.conf"
LOCK = Path("/run/lock/vps-verified-residual-repair.lock")
HEX = re.compile(r"[0-9a-f]{40}\Z")
RELOAD = "/usr/bin/node /srv/projects/iptvpn-bot/tools/pm2/bin/pm2 reload all"


class Blocked(RuntimeError):
    pass


def require(condition, reason):
    if not condition:
        raise Blocked(reason)


def validate_approval(data):
    require(isinstance(data, dict) and set(data) == {
        "schema_version", "repository", "commit", "tree", "source_pr", "source_ci_run"
    }, "invalid_approval_fields")
    require(type(data["schema_version"]) is int and data["schema_version"] == 1
            and data["repository"] == "martaxi-boss/iptvpn-bot", "invalid_approval_scope")
    require(all(isinstance(data[k], str) and HEX.fullmatch(data[k])
                for k in ("commit", "tree")), "invalid_approval_revision")
    require(all(type(data[k]) is int and data[k] > 0
                for k in ("source_pr", "source_ci_run")), "missing_review_receipt")
    return data


def run(args, timeout=30):
    # No inherited Git configuration overrides, terminal auth or Python imports.
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root",
           "LANG": "C", "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0",
           "GIT_OPTIONAL_LOCKS": "0"}
    return subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          env=env, timeout=timeout, check=False)


def checked(args, reason, timeout=30):
    p = run(args, timeout=timeout)
    require(p.returncode == 0, reason)
    return p.stdout


def git(root, *args):
    return checked(["/usr/bin/git", "--no-optional-locks", "-c",
                    "safe.directory=" + str(root), "-c", "core.fsmonitor=false",
                    "-c", "core.hooksPath=/dev/null", "-C", str(root), *args],
                   "git_read_failed")


def verify_release(root, commit, tree):
    require(HEX.fullmatch(commit) and HEX.fullmatch(tree), "invalid_approval_revision")
    require(root.is_dir() and root.resolve() == root
            and (root / ".git").is_dir() and not (root / ".git").is_symlink(),
            "unsafe_checkout")
    require(git(root, "symbolic-ref", "-q", "HEAD").strip() == b"refs/heads/main",
            "checkout_not_main")
    require(git(root, "rev-parse", "--verify", "HEAD").strip() == commit.encode(),
            "unapproved_commit")
    require(git(root, "rev-parse", "--verify", commit + "^{tree}").strip() == tree.encode(),
            "unapproved_tree")
    expected = {}
    for entry in git(root, "ls-tree", "-r", "-z", commit).split(b"\0"):
        if not entry:
            continue
        meta, name = entry.split(b"\t", 1)
        mode, kind, oid = meta.split(b" ")
        rel = Path(os.fsdecode(name))
        require(kind == b"blob" and mode in (b"100644", b"100755")
                and not rel.is_absolute() and ".." not in rel.parts,
                "unsupported_tree_entry")
        p = root / rel
        require(p.is_file() and not p.is_symlink() and p.resolve() == p,
                "tracked_path_missing_or_unsafe")
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as f:
            s = os.fstat(f.fileno())
            require(stat.S_ISREG(s.st_mode), "nonregular_tracked_file")
            require(bool(s.st_mode & stat.S_IXUSR) == (mode == b"100755"),
                    "tracked_mode_changed")
            # Git blob identity is checked from raw working bytes; no Git filters.
            h = hashlib.sha1()
            h.update(("blob " + str(s.st_size) + "\0").encode("ascii"))
            read = 0
            for chunk in iter(lambda: f.read(65536), b""):
                read += len(chunk)
                h.update(chunk)
            after = os.fstat(f.fileno())
            require(read == s.st_size and after.st_mtime_ns == s.st_mtime_ns
                    and after.st_size == s.st_size
                    and h.hexdigest().encode() == oid, "tracked_bytes_changed")
        expected[name] = (mode, oid)
    require(bool(expected), "empty_source_tree")
    indexed = {}
    for entry in git(root, "ls-files", "--stage", "-z").split(b"\0"):
        if not entry:
            continue
        meta, name = entry.split(b"\t", 1)
        mode, oid, stage = meta.split(b" ")
        require(stage == b"0", "unmerged_index")
        indexed[name] = (mode, oid)
    require(indexed == expected, "index_differs_from_approval")
    # Private state, sessions, tools and dependencies intentionally remain
    # ignored by the repository. This gate does not attest those directories.
    require(not git(root, "ls-files", "--others", "--exclude-standard", "-z"),
            "unexpected_untracked_source")
    require(git(root, "rev-parse", "--verify", "HEAD").strip() == commit.encode(),
            "head_changed_during_check")
    return len(expected)


def systemctl_value(prop):
    return checked(["/usr/bin/systemctl", "show", UNIT, "-p", prop, "--value"],
                   "systemd_read_failed").decode("utf-8").strip()


def service_pid():
    require(systemctl_value("ActiveState") == "active", "service_not_active")
    value = systemctl_value("MainPID")
    require(value.isdecimal() and int(value) > 0, "missing_service_pid")
    return value


def safe_dir(path):
    if not path.exists():
        require(path.parent.exists() and path.parent.resolve() == path.parent,
                "unsafe_parent")
        parent = path.parent.stat()
        require(parent.st_uid == 0 and not parent.st_mode & 0o022,
                "untrusted_parent")
        path.mkdir(mode=0o755)
        made = True
    else:
        made = False
    s = path.stat()
    require(path.is_dir() and path.resolve() == path and s.st_uid == 0
            and not s.st_mode & 0o022, "unsafe_install_directory")
    return made


def install_once(path, data, mode):
    if os.path.lexists(path):
        s = path.lstat()
        require(stat.S_ISREG(s.st_mode) and s.st_uid == 0
                and stat.S_IMODE(s.st_mode) == mode
                and path.read_bytes() == data, "existing_guard_differs")
        return False
    fd, tmp = tempfile.mkstemp(prefix=".iptvpn-guard-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
            os.fchmod(file.fileno(), mode)
        # A concurrent or unrelated existing file is never overwritten.
        os.link(tmp, path, follow_symlinks=False)
        return True
    finally:
        os.unlink(tmp)


def render_dropin(approval):
    a = validate_approval(approval)
    check = "/usr/bin/python3 -I " + str(HELPER) + " --check " + a["commit"] + " " + a["tree"]
    # Preserve the original reload command and require the check before it.
    return ("# Managed by the protected VPS release approval.\n[Service]\n"
            "ExecStartPre=" + check + "\n"
            "ExecReload=\nExecReload=" + check + "\nExecReload=" + RELOAD + "\n").encode()


def install(approval, guard_source):
    require(os.geteuid() == 0, "root_required")
    a = validate_approval(approval)
    lock = os.open(LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    created = []
    directories = []
    reloaded = False
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        pid = service_pid()
        count = verify_release(ROOT, a["commit"], a["tree"])
        # Do not replace an unknown installed unit or another existing drop-in.
        require(systemctl_value("FragmentPath") == str(UNIT_FILE)
                and UNIT_FILE.is_file() and not UNIT_FILE.is_symlink()
                and UNIT_FILE.read_bytes() == (ROOT / "deploy/systemd" / UNIT).read_bytes(),
                "unexpected_service_definition")
        existing = set(systemctl_value("DropInPaths").split())
        require(existing.issubset({str(DROPIN)}), "other_dropins_need_review")
        for directory in (HELPER.parent, DROPIN.parent):
            if safe_dir(directory):
                directories.append(directory)
        if install_once(HELPER, guard_source, 0o644):
            created.append(HELPER)
        if install_once(DROPIN, render_dropin(a), 0o644):
            created.append(DROPIN)
        # Exercise the actual installed helper, without changing production files.
        args = ["/usr/bin/python3", "-I", str(HELPER), "--check"]
        checked(args + [a["commit"], a["tree"]], "installed_guard_positive_failed")
        wrong = "0"*40 if a["commit"] != "0"*40 else "1"*40
        denied = run(args + [wrong, a["tree"]])
        require(denied.returncode == 2 and b"unapproved_commit" in denied.stdout,
                "installed_guard_negative_failed")
        checked(["/usr/bin/systemd-analyze", "verify", str(UNIT_FILE)],
                "systemd_verify_failed", timeout=60)
        # Reload definitions, not the application. No restart/reload of UNIT.
        checked(["/usr/bin/systemctl", "daemon-reload"], "daemon_reload_failed", timeout=60)
        reloaded = True
        start = systemctl_value("ExecStartPre")
        reload = systemctl_value("ExecReload")
        require(str(HELPER) in start and a["commit"] in start and a["tree"] in start
                and str(HELPER) in reload and a["commit"] in reload
                and RELOAD in reload and reload.index(str(HELPER)) < reload.index(RELOAD),
                "systemd_guard_not_loaded")
        require(service_pid() == pid, "service_pid_changed")
        require(verify_release(ROOT, a["commit"], a["tree"]) == count,
                "release_changed_after_install")
        return {"status": "ENFORCED", "approved_commit": a["commit"],
                "tracked_files_verified": count, "systemd_start_gate": True,
                "systemd_reload_gate": True, "unapproved_commit_denied": True,
                "service_pid_unchanged": True, "new_credentials": False,
                "source_pr": a["source_pr"], "source_ci_run": a["source_ci_run"]}
    except Exception:
        # Only remove files created by this invocation, never an existing unit.
        for p in reversed(created):
            p.unlink()
        for d in reversed(directories):
            if d.is_dir() and not any(d.iterdir()):
                d.rmdir()
        if created or reloaded:
            run(["/usr/bin/systemctl", "daemon-reload"], timeout=60)
        raise
    finally:
        os.close(lock)


def main():
    try:
        require(len(sys.argv) == 4 and sys.argv[1] == "--check", "invalid_usage")
        count = verify_release(ROOT, sys.argv[2], sys.argv[3])
        print("IPTVPN_RELEASE_GUARD=PASS tracked_files=" + str(count), flush=True)
        return 0
    except Blocked as exc:
        print("IPTVPN_RELEASE_GUARD=DENIED " + str(exc), flush=True)
        return 2
    except Exception:
        print("IPTVPN_RELEASE_GUARD=DENIED unexpected_error", flush=True)
        return 2


if __name__ == "__main__":
    sys.exit(main())
