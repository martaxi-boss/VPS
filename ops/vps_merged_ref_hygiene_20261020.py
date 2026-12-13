#!/usr/bin/env python3
"""Owner-approved retirement of the exact legacy VPS branch inventory.

No VPS SSH, filesystem, app data, secrets or runtime changes. Old unmerged
work is never merged into main: non-ancestor tips and reviewed recovery
anchors are retained at their exact commit in archive tags before removal. Only trusted main may write refs.
"""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

REPO = "martaxi-boss/VPS"
DEFAULT_BRANCH = "main"
SELF_BRANCH = "hygiene/vps-final-reference-review-20261213"
CUTOFF = int(datetime(2026, 12, 1, tzinfo=timezone.utc).timestamp())
MAX_PAGES = 12
MAX_PRUNE = 250
BATCH_SIZE = 10
ARCHIVE = "archive/vps-20261213/"
VALID_BRANCH = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,119}\Z")
RESERVED = {"main", "master", "develop"}
RECOVERY_PREFIXES = ("release/", "recovery/", "vault/", "security/")
# Exact branch-tip snapshot approved for this one-time cleanup.
SNAPSHOT = json.loads(r'''{
  "rea/one-skill-bridge-20261023": "f286b1086733dbf2f4f398370fc454998cd254df",
  "recovery/codex-dual-git-cause-120": "6d0feba6fc127d1b8d068393ec86f7fafacea402",
  "recovery/codex-dual-smoke-no-bytecode-120": "8ffdbb117d63460a23b17aa5431b8d44b7910576",
  "recovery/codex-dual-smoke-readonly-diagnosis-120": "2cba72ce5ac55eabd72db963aafecf420f7c1d79",
  "recovery/codex-publish-write-preflight-134": "301e90e82b60a57d01a2990d074c5f61bf1ead85",
  "release/pink-signing-readiness-20261016": "572d39e87f083c0258bbd3ff897c71f81d107682",
  "release/ruflo-direct-ops-20261108": "d4ae56a9500bb1316e4a21c0b230920238554470",
  "security/pin-vps-ssh-host-key": "c9b18c2d261669ddf9be760a997386074a2b0398",
  "vault/pink-iptv-signing-custody-20261016": "c516f3df8af5c82829bf6b75f2adc62cecd7b480"
}''')
REVIEWED_ANCHORS = {name: sha for name, sha in SNAPSHOT.items()
                    if name.startswith(RECOVERY_PREFIXES)}
SELF_FILES = {
    "ops/vps_merged_ref_hygiene_20261020.py",
    "ops/tests/test_vps_merged_ref_hygiene_20261020.py",
    ".github/workflows/vps-merged-ref-hygiene-20261020.yml",
    "ops/vps_legacy_path_inventory.py",
    "ops/tests/test_vps_legacy_path_inventory.py",
}


class HygieneBlocked(RuntimeError):
    pass


class GitHub:
    def __init__(self, token: str):
        if not token:
            raise HygieneBlocked("github_token_unavailable")
        self.token = token

    def request(self, path: str, method: str = "GET", params: dict | None = None):
        if not path.startswith("/repos/" + REPO + "/"):
            raise HygieneBlocked("github_api_scope_invalid")
        url = "https://api.github.com" + path
        if params:
            url += "?" + urlencode(params)
        headers = {
            "Authorization": "Bearer " + self.token,
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "vps-oneoff-merged-ref-hygiene",
        }
        request = Request(url, headers=headers, method=method)
        try:
            with urlopen(request, timeout=20) as response:
                data = response.read(6_000_000)
                return json.loads(data) if data else None
        except HTTPError as exc:
            # Never include URL, response body or credentials in error details.
            raise HygieneBlocked(f"github_api_http_{exc.code}") from exc

    def list_pages(self, resource: str) -> list[dict]:
        out: list[dict] = []
        for page in range(1, MAX_PAGES + 1):
            items = self.request(f"/repos/{REPO}/{resource}",
                                 params={"per_page": 100, "page": page})
            if not isinstance(items, list):
                raise HygieneBlocked("github_list_invalid")
            out.extend(items)
            if len(items) < 100:
                return out
        raise HygieneBlocked("github_pagination_limit_exceeded")


def pages(github, resource, **params):
    result = []
    for page in range(1, MAX_PAGES + 1):
        values = github.request(
            f"/repos/{REPO}/{resource}",
            params={**params, "per_page": 100, "page": page},
        )
        if not isinstance(values, list):
            raise HygieneBlocked("invalid_paginated_response")
        result.extend(values)
        if len(values) < 100:
            return result
    raise HygieneBlocked("pagination_limit_exceeded")


def git(*args):
    p = subprocess.run(["git", *args], capture_output=True, text=True, timeout=120)
    if p.returncode:
        raise HygieneBlocked("git_" + args[0] + "_failed")
    return p.stdout


def ancestor(sha, main):
    p = subprocess.run(
        ["git", "merge-base", "--is-ancestor", sha, main],
        capture_output=True, timeout=30,
    )
    if p.returncode not in (0, 1):
        raise HygieneBlocked("ancestry_unavailable")
    return p.returncode == 0


def valid_name(name):
    return (
        isinstance(name, str) and VALID_BRANCH.fullmatch(name) is not None
        and name not in RESERVED and ".." not in name
        and "//" not in name and not name.endswith("/")
    )


def used_by_pr(prs):
    return {
        obj.get("ref")
        for p in prs
        for obj in (p.get("head") or {}, p.get("base") or {})
        if (obj.get("repo") or {}).get("full_name") == REPO
    }


def exact_merged(closed, name, sha):
    return [
        p for p in closed
        if p.get("merged_at")
        and (p.get("head") or {}).get("ref") == name
        and (p.get("head") or {}).get("sha") == sha
        and ((p.get("head") or {}).get("repo") or {}).get("full_name") == REPO
        and (p.get("base") or {}).get("ref") == DEFAULT_BRANCH
        and ((p.get("base") or {}).get("repo") or {}).get("full_name") == REPO
    ]


def decide(b, snapshot, closed, used, referenced, active, timestamp, integrated, main):
    name = b.get("name")
    sha = (b.get("commit") or {}).get("sha", "")
    if name == DEFAULT_BRANCH:
        return "main"
    if not valid_name(name) or b.get("protected") is not False:
        return "protected_or_reserved"
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        return "invalid_tip"
    if name in used or name in active:
        return "active"
    if name in referenced:
        return "referenced"
    if name == SELF_BRANCH:
        if integrated and any(
            p.get("merge_commit_sha") == main for p in exact_merged(closed, name, sha)
        ):
            return "retire_integrated"
        return "current_cleanup_pr"
    if snapshot.get(name) != sha:
        return "outside_snapshot_or_changed"
    if timestamp >= CUTOFF:
        return "recent_tip"
    # Preserve deliberately named recovery / signing / security anchors;
    # only retire them after a separate evidence-based owner review.
    if name.casefold().startswith(RECOVERY_PREFIXES):
        if REVIEWED_ANCHORS.get(name) == sha:
            return "archive_recovery_anchor"
        return "recovery_anchor"
    if integrated:
        return "retire_integrated"
    if exact_merged(closed, name, sha):
        return "archive_merged_tip"
    return "archive_unmerged_tip"


def references(names):
    """Preserve any exact branch reference in tracked current source/evidence."""
    found = set()
    for path in git("ls-files", "-z").split("\0"):
        if not path or path in SELF_FILES:
            continue
        p = Path(path)
        if p.is_symlink() or not p.is_file():
            continue
        if p.stat().st_size > 5_000_000:
            # Do not silently skip an oversized tracked file.
            raise HygieneBlocked("tracked_reference_scan_size_limit")
        data = p.read_bytes()
        if b"\0" in data[:8192]:
            continue
        for name in names - found:
            if name.encode() in data:
                found.add(name)
    return found


def active_refs(github):
    active = set()
    for status in ("queued", "in_progress", "requested", "waiting", "pending"):
        for page in range(1, MAX_PAGES + 1):
            result = github.request(
                f"/repos/{REPO}/actions/runs",
                params={"status": status, "per_page": 100, "page": page},
            )
            runs = result.get("workflow_runs") if isinstance(result, dict) else None
            if not isinstance(runs, list):
                raise HygieneBlocked("active_workflow_inventory_invalid")
            for run in runs:
                if isinstance(run.get("head_branch"), str):
                    active.add(run["head_branch"])
                active.update(used_by_pr(run.get("pull_requests") or []))
            if len(runs) < 100:
                break
        else:
            raise HygieneBlocked("active_workflow_pagination_limit")
    return active


def live_main(github):
    b = github.request(f"/repos/{REPO}/branches/main")
    sha = (b.get("commit") or {}).get("sha")
    if b.get("protected") is not True or not re.fullmatch(r"[0-9a-f]{40}", sha or ""):
        raise HygieneBlocked("main_not_protected_or_unknown")
    return sha


def remote_refs():
    return {
        ref: sha for sha, ref in
        (line.split("\t", 1) for line in git("ls-remote", "--refs", "origin").splitlines())
    }


def make_plan(github, main, branches, closed):
    names = {b["name"] for b in branches if b["name"] != DEFAULT_BRANCH}
    referenced = references(names)
    host_refs = json.loads(os.environ.get("VPS_HOST_HELD_REFS", "[]"))
    if not isinstance(host_refs, list) or not all(isinstance(n, str) for n in host_refs):
        raise HygieneBlocked("invalid_host_reference_evidence")
    referenced.update(host_refs)
    used = used_by_pr(pages(github, "pulls", state="open"))
    active = active_refs(github)
    plan = []
    for b in branches:
        name, sha = b["name"], b["commit"]["sha"]
        if name == DEFAULT_BRANCH:
            continue
        local = git("rev-parse", "--verify", "refs/remotes/origin/" + name).strip()
        if local != sha:
            raise HygieneBlocked("branch_fetch_snapshot_mismatch")
        stamp = int(git("show", "-s", "--format=%ct", sha).strip())
        integrated = ancestor(sha, main)
        decision = decide(b, SNAPSHOT, closed, used, referenced, active,
                          stamp, integrated, main)
        plan.append({"name": name, "sha": sha, "decision": decision})
    return sorted(plan, key=lambda x: x["name"])


def retire(github, main, eligible, report):
    for index in range(0, len(eligible), BATCH_SIZE):
        if live_main(github) != main:
            raise HygieneBlocked("main_changed_during_cleanup")
        branches = {b["name"]: b for b in pages(github, "branches")}
        used = used_by_pr(pages(github, "pulls", state="open"))
        active = active_refs(github)
        refs = remote_refs()
        leases = []
        updates = []
        batch = []
        for item in eligible[index:index+BATCH_SIZE]:
            name, sha, decision = item["name"], item["sha"], item["decision"]
            ref = "refs/heads/" + name
            current = branches.get(name)
            if (not current or current.get("protected") is not False
                    or current["commit"]["sha"] != sha or refs.get(ref) != sha
                    or name in used or name in active):
                report["preserved_changed_or_active"] += 1
                continue
            if decision.startswith("archive_"):
                tag = "refs/tags/" + ARCHIVE + name
                if tag in refs and refs[tag] != sha:
                    report["preserved_archive_collision"] += 1
                    continue
                if tag not in refs:
                    leases.append("--force-with-lease=" + tag + ":")
                    updates.append(sha + ":" + tag)
            leases.append("--force-with-lease=" + ref + ":" + sha)
            updates.append(":" + ref)
            batch.append(item)
        if not batch:
            continue
        # The archive tag creation and branch deletion are one atomic push.
        # Explicit leases ensure no concurrent branch update is discarded.
        git("push", "--atomic", *leases, "origin", *updates)
        after = remote_refs()
        for item in batch:
            name, sha, decision = item["name"], item["sha"], item["decision"]
            if "refs/heads/" + name in after:
                raise HygieneBlocked("retired_branch_still_present")
            if decision.startswith("archive_"):
                if after.get("refs/tags/" + ARCHIVE + name) != sha:
                    raise HygieneBlocked("archive_tip_not_verified")
                report["archive_verified"] += 1
            report["retired"] += 1
        print("VPS_REF_BATCH=" + json.dumps({"retired": report["retired"],
                                             "archive_verified": report["archive_verified"]}),
              flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", required=True, choices=["audit", "clean"])
    args = parser.parse_args()
    if os.environ.get("GITHUB_REPOSITORY") != REPO:
        raise HygieneBlocked("repository_mismatch")
    if args.mode == "clean" and (
        os.environ.get("GITHUB_EVENT_NAME") != "push"
        or os.environ.get("GITHUB_REF") != "refs/heads/main"
    ):
        raise HygieneBlocked("cleanup_requires_trusted_main_push")
    if args.mode == "clean" and os.environ.get("VPS_HOST_INVENTORY_OK") != "yes":
        raise HygieneBlocked("host_reference_inventory_required")
    github = GitHub(os.environ.get("GITHUB_TOKEN", ""))
    main_sha = live_main(github)
    if args.mode == "clean" and main_sha != os.environ.get("GITHUB_SHA"):
        raise HygieneBlocked("main_no_longer_exact_reviewed_revision")
    if git("rev-parse", "refs/remotes/origin/main").strip() != main_sha:
        raise HygieneBlocked("main_fetch_snapshot_mismatch")
    branches = pages(github, "branches")
    closed = pages(github, "pulls", state="closed")
    plan = make_plan(github, main_sha, branches, closed)
    eligible = [p for p in plan if p["decision"].startswith(("retire_", "archive_"))]
    if len(eligible) > MAX_PRUNE:
        raise HygieneBlocked("candidate_count_over_strict_limit")
    counts = dict(Counter(p["decision"] for p in plan))
    report = {"status": "AUDIT_ONLY" if args.mode == "audit" else "REFS_RETIRED",
              "total_branches_before": len(branches), "decisions": counts,
              "eligible": len(eligible), "retired": 0, "archive_verified": 0,
              "preserved_changed_or_active": 0, "preserved_archive_collision": 0,
              "runtime_files_deleted": 0, "vps_actions": 0}
    print("VPS_REF_PLAN=" + json.dumps(plan, sort_keys=True), flush=True)
    if args.mode == "clean":
        retire(github, main_sha, eligible, report)
        if live_main(github) != main_sha:
            raise HygieneBlocked("main_changed_after_cleanup")
        remaining = pages(github, "branches")
        report["total_branches_after"] = len(remaining)
        print("VPS_REF_REMAINING=" + json.dumps([b["name"] for b in remaining]), flush=True)
    print("VPS_GITHUB_REF_HYGIENE=" + json.dumps(report, sort_keys=True), flush=True)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as file:
            file.write("## VPS branch retirement\n\n")
            file.write("\x60\x60\x60json\n" + json.dumps(report, indent=2) + "\n\x60\x60\x60\n")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except HygieneBlocked as exc:
        print("VPS_GITHUB_REF_HYGIENE=" + json.dumps({"status": "BLOCKED",
                                                     "reason": str(exc)}), flush=True)
        raise SystemExit(2)
