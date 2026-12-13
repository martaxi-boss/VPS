import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import iptvpn_release_guard as g


class ReleaseGuardTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.invalid")
        (self.root / "main.py").write_text("print('reviewed')\n")
        (self.root / ".gitignore").write_text("/private/\n")
        self.git("add", ".")
        self.git("commit", "-qm", "approved")
        self.sha = self.git("rev-parse", "HEAD")
        self.tree = self.git("rev-parse", "HEAD^{tree}")

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.root), *args],
                                       stderr=subprocess.DEVNULL, text=True).strip()

    def test_exact_approved_and_private_ignored(self):
        (self.root / "private").mkdir()
        (self.root / "private" / "example").write_text("not tracked")
        self.assertEqual(g.verify_release(self.root, self.sha, self.tree), 2)

    def test_unapproved_commit_and_tree(self):
        with self.assertRaisesRegex(g.Blocked, "unapproved_commit"):
            g.verify_release(self.root, "0"*40, self.tree)
        with self.assertRaisesRegex(g.Blocked, "unapproved_tree"):
            g.verify_release(self.root, self.sha, "0"*40)

    def test_modified_bytes_and_staged_changes(self):
        (self.root / "main.py").write_text("changed")
        with self.assertRaisesRegex(g.Blocked, "tracked_bytes_changed"):
            g.verify_release(self.root, self.sha, self.tree)
        (self.root / "main.py").write_text("print('reviewed')\n")
        (self.root / "new.py").write_text("new")
        self.git("add", "new.py")
        with self.assertRaisesRegex(g.Blocked, "index_differs"):
            g.verify_release(self.root, self.sha, self.tree)

    def test_untracked_source_and_symlink_are_denied(self):
        (self.root / "new.py").write_text("new")
        with self.assertRaisesRegex(g.Blocked, "unexpected_untracked"):
            g.verify_release(self.root, self.sha, self.tree)
        (self.root / "new.py").unlink()
        (self.root / "main.py").unlink()
        (self.root / "main.py").symlink_to(self.root / ".gitignore")
        with self.assertRaisesRegex(g.Blocked, "unsafe"):
            g.verify_release(self.root, self.sha, self.tree)

    def test_manifest_and_reload_order(self):
        a = dict(schema_version=1, repository="martaxi-boss/iptvpn-bot",
                 commit=self.sha, tree=self.tree, source_pr=8, source_ci_run=1)
        text = g.render_dropin(a).decode()
        self.assertIn("ExecStartPre=/usr/bin/python3 -I", text)
        self.assertLess(text.index("ExecReload=/usr/bin/python3"),
                        text.index("ExecReload=/usr/bin/node"))
        with self.assertRaises(g.Blocked):
            g.validate_approval(dict(a, commit="main"))
        with self.assertRaises(g.Blocked):
            g.validate_approval(dict(a, source_pr=0))


if __name__ == "__main__":
    unittest.main()
