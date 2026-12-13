import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import vps_legacy_path_inventory as inv


class LegacyPathTests(unittest.TestCase):
    def test_path_states(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(inv.path_state(root / "absent"), "absent")
            target = root / "directory"
            target.mkdir()
            self.assertEqual(inv.path_state(target), "physical_directory")
            link = root / "link"
            link.symlink_to(target)
            self.assertEqual(inv.path_state(link), "live_symlink")
            link.unlink()
            link.symlink_to(root / "missing")
            self.assertEqual(inv.path_state(link), "dangling_symlink")

    def test_exact_consumer_matching(self):
        self.assertTrue(inv.matched(b"WorkingDirectory=/opt/hopper/bin", "/opt/hopper"))
        self.assertFalse(inv.matched(b"/opt/hopper-new", "/opt/hopper"))
        self.assertTrue(inv.matched(b"refs/heads/security/pin-vps-ssh-host-key\n",
                                    "security/pin-vps-ssh-host-key"))


if __name__ == "__main__":
    unittest.main()
