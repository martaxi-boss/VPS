import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import vps_verified_residual_repair as r


class RepairTests(unittest.TestCase):
    def test_equivalent_private_config_only(self):
        before = b'TOKEN_DO_BOT: str = "test-only"\nprint("same")\n'
        after = b'import os\nTOKEN_DO_BOT: str = os.environ.get("TEST_TOKEN", "").strip()\nprint("same")\n'
        self.assertEqual(r.credential_equivalence(before, after), (b"test-only", b"TEST_TOKEN"))
        with self.assertRaises(r.Blocked):
            r.credential_equivalence(before, after.replace(b'print("same")', b'print("changed")'))

    def test_ignore_rules_must_be_preserved(self):
        self.assertTrue(r.ignore_patterns(b"# note\n/private/\n").issubset(
            r.ignore_patterns(b"/private/\n/data/\n")))
        self.assertFalse(r.ignore_patterns(b"/local-extra/\n").issubset(
            r.ignore_patterns(b"/private/\n")))


if __name__ == "__main__":
    unittest.main()
