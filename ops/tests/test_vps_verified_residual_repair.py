import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import vps_verified_residual_repair as r


class RepairTests(unittest.TestCase):
    def test_runtime_source_is_never_rewritten(self):
        for name in ("main.py", "start.sh", "stop.sh", "ecosystem.config.js"):
            self.assertNotIn(name, r.REPAIR_NAMES)
        self.assertIn(".github/workflows/source-ci.yml", r.REPAIR_NAMES)

    def test_ignore_rules_must_be_preserved(self):
        self.assertTrue(r.ignore_patterns(b"# note\n/private/\n").issubset(
            r.ignore_patterns(b"/private/\n/data/\n")))
        self.assertFalse(r.ignore_patterns(b"/local-extra/\n").issubset(
            r.ignore_patterns(b"/private/\n")))


if __name__ == "__main__":
    unittest.main()
