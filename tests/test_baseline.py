import os
import tempfile
import unittest

from antiteleware import baseline, detect


class TestBaselineLogic(unittest.TestCase):
    def test_record_and_known(self):
        d = {}
        self.assertTrue(baseline.record(d, "/usr/bin/x", "8.8.8.8", 1.0))
        self.assertFalse(baseline.record(d, "/usr/bin/x", "8.8.8.8", 2.0))  # seen
        self.assertTrue(baseline.is_known(d, "/usr/bin/x", "8.8.8.8"))
        self.assertFalse(baseline.is_known(d, "/usr/bin/x", "9.9.9.9"))
        self.assertEqual(d["pairs"]["/usr/bin/x\x1f8.8.8.8"]["count"], 2)

    def test_identity_prefers_exe_and_strips_deleted(self):
        self.assertEqual(baseline.identity(
            {"exe": "/tmp/x (deleted)", "comm": "x"}), "/tmp/x")
        self.assertEqual(baseline.identity({"exe": "", "comm": "node"}), "node")

    def test_dest_key_prefers_host(self):
        self.assertEqual(baseline.dest_key(
            {"rem_host": "Evil.NET", "rem_ip": "1.2.3.4"}), "evil.net")
        self.assertEqual(baseline.dest_key({"rem_ip": "1.2.3.4"}), "1.2.3.4")

    def test_save_load_roundtrip(self):
        d = {}
        baseline.record(d, "/usr/bin/x", "8.8.8.8", 1.0)
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "bl.json")
            baseline.save(p, d)
            self.assertTrue(baseline.is_known(baseline.load(p), "/usr/bin/x", "8.8.8.8"))
        self.assertEqual(baseline.load("/no/such/file.json"), {})


class TestNewDestinationSignal(unittest.TestCase):
    def _obs(self, **kw):
        base = {"pid": 1, "comm": "python3", "exe": "/usr/bin/python3",
                "tty_nr": 1, "rem_ip": "8.8.8.8", "rem_port": 443, "open_files": []}
        base.update(kw)
        return base

    def test_fires_only_with_collection_signal(self):
        # new third-party peer + a process that reads creds -> novelty matters
        f = detect.score_observation(
            self._obs(open_files=["/home/u/.ssh/id_ed25519"]), new_destination=True)
        self.assertIn("new_destination", f["signals"])
        # new peer but NO collection (plain egress, e.g. browser CDN churn) -> quiet
        f2 = detect.score_observation(self._obs(open_files=[]), new_destination=True)
        self.assertNotIn("new_destination", f2["signals"])

    def test_not_for_private_dest(self):
        f = detect.score_observation(
            self._obs(rem_ip="192.168.1.9",
                      open_files=["/home/u/.ssh/id_ed25519"]),
            new_destination=True)
        self.assertNotIn("new_destination", f["signals"])


if __name__ == "__main__":
    unittest.main()
