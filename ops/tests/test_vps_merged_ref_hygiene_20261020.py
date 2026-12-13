"""Offline safety contract for the exact owner-approved retirement."""
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import vps_merged_ref_hygiene_20261020 as h

SHA = "a" * 40
OTHER = "b" * 40
MAIN = "c" * 40
NAME = "fix/old"
OLD = h.CUTOFF - 1


def branch(name=NAME, sha=SHA, protected=False):
    return {"name": name, "commit": {"sha": sha}, "protected": protected}


def merged(name=NAME, sha=SHA, merge=MAIN):
    return {"merged_at": "2026-11-01T00:00:00Z", "merge_commit_sha": merge,
            "head": {"ref": name, "sha": sha, "repo": {"full_name": h.REPO}},
            "base": {"ref": "main", "repo": {"full_name": h.REPO}}}


class RetirementTests(unittest.TestCase):
    def decision(self, b=None, snapshot=None, closed=(), used=(), referenced=(),
                 active=(), timestamp=OLD, integrated=False):
        return h.decide(
            b or branch(), {NAME: SHA} if snapshot is None else snapshot,
            closed, set(used), set(referenced), set(active),
            timestamp, integrated, MAIN,
        )

    def test_exact_snapshot_integrated_can_retire(self):
        self.assertEqual(self.decision(integrated=True), "retire_integrated")

    def test_nonancestor_is_archived_not_merged(self):
        self.assertEqual(self.decision(), "archive_unmerged_tip")
        self.assertEqual(self.decision(closed=[merged()]), "archive_merged_tip")

    def test_changed_or_new_ref_never_retired(self):
        self.assertEqual(self.decision(b=branch(sha=OTHER)),
                         "outside_snapshot_or_changed")
        self.assertEqual(self.decision(snapshot={}), "outside_snapshot_or_changed")

    def test_protected_main_recovery_and_recent_are_preserved(self):
        self.assertEqual(self.decision(b=branch("main")), "main")
        self.assertEqual(self.decision(b=branch(protected=True)), "protected_or_reserved")
        self.assertEqual(self.decision(timestamp=h.CUTOFF), "recent_tip")
        for name in ("release/old", "vault/old", "recovery/old", "security/old"):
            self.assertEqual(self.decision(b=branch(name), snapshot={name: SHA}),
                             "recovery_anchor")

    def test_reviewed_exact_recovery_anchor_archives_even_if_integrated(self):
        for name, sha in h.REVIEWED_ANCHORS.items():
            with self.subTest(name=name):
                b = branch(name, sha)
                self.assertEqual(self.decision(b=b, snapshot={name: sha}, integrated=True),
                                 "archive_recovery_anchor")
                self.assertEqual(self.decision(b=b, snapshot={name: sha}, referenced=[name]),
                                 "referenced")
                self.assertEqual(self.decision(b=branch(name, OTHER), snapshot={name: sha}),
                                 "outside_snapshot_or_changed")

    def test_retired_rea_exact_ref_only_and_live_reference_wins(self):
        name = h.RETIRED_REA
        sha = h.SNAPSHOT[name]
        b = branch(name, sha)
        self.assertEqual(self.decision(b=b, snapshot={name: sha}, timestamp=h.CUTOFF + 1),
                         "archive_retired_rea")
        self.assertEqual(self.decision(b=b, snapshot={name: sha}, referenced=[name]),
                         "referenced")
        self.assertEqual(self.decision(b=branch(name, OTHER), snapshot={name: sha}),
                         "outside_snapshot_or_changed")

    def test_active_referenced_and_open_pr_are_preserved(self):
        self.assertEqual(self.decision(used=[NAME]), "active")
        self.assertEqual(self.decision(active=[NAME]), "active")
        self.assertEqual(self.decision(referenced=[NAME]), "referenced")

    def test_own_branch_requires_exact_current_merged_ancestry(self):
        b = branch(h.SELF_BRANCH)
        self.assertEqual(self.decision(b=b, integrated=True), "current_cleanup_pr")
        self.assertEqual(self.decision(b=b, closed=[merged(h.SELF_BRANCH)],
                                       integrated=True), "retire_integrated")
        self.assertEqual(self.decision(b=b, closed=[merged(h.SELF_BRANCH, merge=OTHER)],
                                       integrated=True), "current_cleanup_pr")

    def test_unsafe_branch_name(self):
        for name in ("../main", "fix//old", "fix/../main", "fix/with space"):
            self.assertEqual(self.decision(b=branch(name)), "protected_or_reserved")

    def test_write_guard_before_api(self):
        with patch.dict(os.environ, {"GITHUB_REPOSITORY": h.REPO,
                                    "GITHUB_EVENT_NAME": "pull_request",
                                    "GITHUB_REF": "refs/pull/1/merge"}):
            with patch("sys.argv", ["cleanup", "--mode", "clean"]):
                with self.assertRaises(h.HygieneBlocked):
                    h.main()


if __name__ == "__main__":
    unittest.main()
