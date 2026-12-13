#!/usr/bin/env python3
"""Align the already-live bot's CI metadata; retire only recoverable Git refs.

No application source, configuration, installed unit, credentials, historical
archive, or running process is changed. All output is sanitized readback.
"""
import fcntl
import json
import os
from pathlib import Path
import re
import subprocess

BOT = Path("/srv/projects/iptvpn-bot")
BOT_OLD = "bc6e4a6cd540818c96a906572a9d099d17321829"
BOT_MAIN = "d19cfb532ec61071f3548be69612514bd3651c40"
BOT_UNIT = "pm2-iptvpn-bot.service"
ARCHIVE_PREFIX = "refs/tags/archive/iptvpn-20261213/"
REPAIR_NAMES = {".github/workflows/source-ci.yml",
                ".github/scripts/branch-hygiene.py",
                ".github/scripts/test-branch-hygiene.py"}
REVIEWED = {
    "hygiene/remove-cross-project-pm2-launchers-20261104": "f27f06867a9ce729961b695a4aba59ed30439f93",
    "ops/independent-pm2-home-20261104": "7494a4775a796fcb47a65fdc7c57729db488c7bd",
    "ops/pm2-private-standalone-20261104": "1b6a0a8337a678510f695126ad48041dfd2b3339",
    "ops/project-local-runtime-20261104": "585c8aa010985a9c7fa7dd855a51e78998e6cbf2",
    "reconcile/vps-installed-20261105": "6d26ea34a5843dae1e3d48e276ad05b54f614d1b",
    "security/iptvpn-bot-secret-vault-001": "6d26ea34a5843dae1e3d48e276ad05b54f614d1b",
    "hygiene/align-production-token-guard-20261213": "78b76c97a01dc6c7c8bfd1f6d2c54e70a4273e56",
    "hygiene/final-branch-cleanup-20261213": "df585f6eec5c9daab62bc0844b718a243f688fe3",
    "hygiene/verified-ref-cleanup-20261213": "3174d24affbebd9940299ba69fd6453fc0117850",
}


class Blocked(RuntimeError):
    pass


def require(condition, reason):
    if not condition:
        raise Blocked(reason)


def run(args, check=True, **kwargs):
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            timeout=90, env=env, **kwargs)
    if check and result.returncode:
        raise Blocked("command_failed")
    return result


def git(*args, check=True, **kwargs):
    return run(["git", "-c", "safe.directory=" + str(BOT),
                "-c", "core.hooksPath=/dev/null", "-C", str(BOT), *args],
               check=check, **kwargs)


def value(*args):
    return git(*args).stdout.decode("ascii").strip()


def active():
    return run(["systemctl", "is-active", "--quiet", BOT_UNIT], check=False).returncode == 0


def pid():
    result = run(["systemctl", "show", BOT_UNIT, "-p", "MainPID", "--value"]).stdout.strip()
    require(result.isdigit() and int(result) > 0, "missing_service_pid")
    return result


def tree(commit):
    result = {}
    for entry in git("ls-tree", "-r", "-z", commit).stdout.split(b"\0"):
        if not entry:
            continue
        meta, name = entry.split(b"\t", 1)
        mode, kind, sha = meta.split(b" ")
        name = os.fsdecode(name)
        require(kind == b"blob" and mode in (b"100644", b"100755")
                and not Path(name).is_absolute() and ".." not in Path(name).parts,
                "unexpected_tree_entry")
        result[name] = (mode, sha)
    return result


def tree_delta(before, after):
    return {name for name in before.keys() | after.keys()
            if before.get(name) != after.get(name)}


def identity(name, item):
    p = BOT / name
    if not p.is_file() or p.is_symlink() or p.resolve() != p:
        return False
    mode, sha = item
    return (git("hash-object", "--no-filters", "--", name).stdout.strip() == sha
            and bool(p.stat().st_mode & 0o111) == (mode == b"100755"))


def clean():
    return (git("diff", "--quiet", check=False).returncode == 0
            and git("diff", "--cached", "--quiet", check=False).returncode == 0)


def remote_refs():
    refs = {}
    for row in git("ls-remote", "--refs", "origin").stdout.decode("ascii").splitlines():
        sha, ref = row.split("\t")
        require(re.fullmatch(r"[a-f0-9]{40}", sha) is not None, "invalid_remote_tip")
        refs[ref] = sha
    require({k: v for k, v in refs.items() if k.startswith("refs/heads/")}
            == {"refs/heads/main": BOT_MAIN}, "remote_not_single_reviewed_main")
    return refs


def safe_retire(name, sha, remote, integrated):
    return (REVIEWED.get(name) == sha
            and (integrated or remote.get(ARCHIVE_PREFIX + name) == sha))


def retirement_plan(remote):
    changes, held = [], []
    raw = value("for-each-ref", "--format=%(refname)%09%(objectname)%09%(symref)",
                "refs/heads/", "refs/remotes/origin/")
    for row in raw.splitlines():
        parts = row.split("\t")
        ref, sha = parts[:2]
        sym = parts[2] if len(parts) == 3 else ""
        if ref in ("refs/heads/main", "refs/remotes/origin/main"):
            require(sha == BOT_MAIN and not sym, "main_changed")
            continue
        if ref == "refs/remotes/origin/HEAD":
            require(sym == "refs/remotes/origin/main", "unexpected_origin_head")
            continue
        prefix = "refs/heads/" if ref.startswith("refs/heads/") else "refs/remotes/origin/"
        name = ref[len(prefix):]
        require(not sym and re.fullmatch(r"[a-f0-9]{40}", sha)
                and git("check-ref-format", ref, check=False).returncode == 0,
                "invalid_local_ref")
        integrated = git("merge-base", "--is-ancestor", sha, BOT_MAIN, check=False)
        require(integrated.returncode in (0, 1), "ancestry_unavailable")
        if safe_retire(name, sha, remote, integrated.returncode == 0):
            changes.append((ref, sha))
        else:
            held.append(ref)
    return changes, held


def align_bot():
    require(BOT.is_dir() and BOT.resolve() == BOT and (BOT / ".git").is_dir()
            and not (BOT / ".git").is_symlink(), "bot_root_unavailable")
    require(active(), "bot_service_inactive")
    service_pid = pid()
    require(value("symbolic-ref", "-q", "HEAD") == "refs/heads/main",
            "unexpected_bot_branch")
    require(git("worktree", "list", "--porcelain").stdout.count(b"worktree ") == 1,
            "multiple_worktrees")
    require(clean(), "dirty_tracked_files")
    current = value("rev-parse", "HEAD")
    require(current in (BOT_OLD, BOT_MAIN), "unexpected_bot_head")
    origin = git("config", "--get", "remote.origin.url").stdout.strip()
    require(re.fullmatch(rb"(?:https://(?:[^/@\s]+@)?github\.com/|git@github\.com:|ssh://git@github\.com/)martaxi-boss/iptvpn-bot(?:\.git)?/?",
                         origin) is not None, "unexpected_bot_origin")
    remote = remote_refs()
    git("fetch", "--quiet", "--no-tags", "origin", "main:refs/remotes/origin/main")
    require(value("rev-parse", "refs/remotes/origin/main") == BOT_MAIN,
            "cached_main_changed")
    require(git("merge-base", "--is-ancestor", BOT_OLD, BOT_MAIN, check=False).returncode == 0,
            "not_fast_forward")
    before, after = tree(BOT_OLD), tree(BOT_MAIN)
    require(tree_delta(before, after) == REPAIR_NAMES, "unexpected_source_delta")
    require(all(identity(name, item) for name, item in (before if current == BOT_OLD else after).items()),
            "working_tree_bytes_differ")
    unit = Path("/etc/systemd/system/" + BOT_UNIT)
    require(unit.is_file() and unit.read_bytes() ==
            git("show", BOT_MAIN + ":deploy/systemd/" + BOT_UNIT).stdout,
            "installed_unit_differs")
    if current == BOT_OLD:
        require(all(not os.path.lexists(BOT / name) for name in REPAIR_NAMES - before.keys()),
                "new_metadata_collision")
        metadata_owner = (BOT / ".github").stat()
        workflow_owner = (BOT / ".github/workflows/source-ci.yml").stat()
        require((BOT / ".github").resolve() == BOT / ".github"
                and not os.path.lexists(BOT / ".github/scripts"), "unsafe_metadata_path")
        git("merge", "--ff-only", "--no-overwrite-ignore", BOT_MAIN)
        for name in REPAIR_NAMES:
            owner = workflow_owner if name in before else metadata_owner
            os.chown(BOT / name, owner.st_uid, owner.st_gid, follow_symlinks=False)
        os.chown(BOT / ".github/scripts", metadata_owner.st_uid, metadata_owner.st_gid,
                 follow_symlinks=False)
    require(value("rev-parse", "HEAD") == BOT_MAIN and clean()
            and all(identity(name, item) for name, item in after.items()), "alignment_readback_failed")
    require(active() and pid() == service_pid, "service_changed")
    plan, held = retirement_plan(remote)
    require(not held, "unreviewed_local_refs_preserved")
    require(remote_refs() == remote and clean() and pid() == service_pid and active(),
            "state_changed_before_retirement")
    if plan:
        commands = ["start", "verify refs/heads/main " + BOT_MAIN,
                    "verify refs/remotes/origin/main " + BOT_MAIN]
        commands.extend("delete " + ref + " " + sha for ref, sha in plan)
        commands.extend(["prepare", "commit", ""])
        git("update-ref", "--stdin", input="\n".join(commands).encode("ascii"))
    local = value("for-each-ref", "--format=%(refname)", "refs/heads/")
    tracking = set(value("for-each-ref", "--format=%(refname)",
                         "refs/remotes/origin/").splitlines())
    require(local == "refs/heads/main"
            and tracking in ({"refs/remotes/origin/main"},
                             {"refs/remotes/origin/main", "refs/remotes/origin/HEAD"})
            and value("rev-parse", "HEAD") == BOT_MAIN
            and value("rev-parse", "refs/remotes/origin/main") == BOT_MAIN
            and clean() and active() and pid() == service_pid, "final_readback_failed")
    return {"status": "ALIGNED", "head": BOT_MAIN, "tracked_clean": True,
            "same_service_pid": True, "runtime_source_unchanged": True,
            "local_branches": 1, "origin_branches": 1,
            "retired_local_refs": len(plan), "historical_archives_untouched": True}


def main():
    require(os.geteuid() == 0, "root_required")
    fd = os.open("/run/lock/vps-verified-residual-repair.lock",
                 os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        result = align_bot()
        print("VPS_VERIFIED_RESIDUAL_REPAIR=" + json.dumps({"bot": result}, sort_keys=True),
              flush=True)
    finally:
        os.close(fd)


if __name__ == "__main__":
    try:
        main()
    except Blocked as exc:
        print("VPS_VERIFIED_RESIDUAL_REPAIR=" + json.dumps(
            {"bot": {"status": "BLOCKED", "reason": str(exc)}}), flush=True)
        raise SystemExit(2)
    except Exception:
        print("VPS_VERIFIED_RESIDUAL_REPAIR=BLOCKED_PRECONDITION", flush=True)
        raise SystemExit(2)
