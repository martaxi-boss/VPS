import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import vps_verified_residual_repair as r


class RepairTests(unittest.TestCase):
    def test_exact_metadata_only(self):
        self.assertEqual(r.REPAIR_NAMES, {".github/workflows/source-ci.yml",
            ".github/scripts/branch-hygiene.py", ".github/scripts/test-branch-hygiene.py"})
        before = {"main.py": (b"100644", b"a")}
        after = dict(before, **{".github/workflows/source-ci.yml": (b"100644", b"b")})
        self.assertEqual(r.tree_delta(before, after), {".github/workflows/source-ci.yml"})
        after["main.py"] = (b"100644", b"changed")
        self.assertIn("main.py", r.tree_delta(before, after))

    def test_archive_or_ancestry_required_for_exact_reviewed_tip(self):
        name, sha = next(iter(r.REVIEWED.items()))
        remote = {r.ARCHIVE_PREFIX + name: sha}
        self.assertTrue(r.safe_retire(name, sha, remote, False))
        self.assertTrue(r.safe_retire(name, sha, {}, True))
        self.assertFalse(r.safe_retire(name, sha, {}, False))
        self.assertFalse(r.safe_retire(name, "f"*40, remote, True))
        self.assertFalse(r.safe_retire("unknown", sha, remote, True))


if __name__ == "__main__":
    unittest.main()
