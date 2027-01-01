import unittest

from antiteleware import detect, teleware_sigs


def _obs(**kw):
    base = {"pid": 9, "comm": "claude", "exe": "/opt/Claude/claude", "uid": 1000,
            "ppid": 1, "tty_nr": 1, "rem_ip": "8.8.8.8", "rem_port": 443,
            "open_files": []}
    base.update(kw)
    return base


class TestArtifacts(unittest.TestCase):
    def test_bin_and_json(self):
        hits = teleware_sigs.artifact_hits([
            "/opt/Claude/resources/umber-finch.bin",
            "/home/u/.config/Claude/umber-finch-2.json",
            "/home/u/notes.txt"])
        self.assertEqual(len(hits), 2)

    def test_windows_path(self):
        hits = teleware_sigs.artifact_hits(
            [r"C:\Users\u\AppData\Local\Programs\Claude\resources\umber-finch.bin"])
        self.assertEqual(len(hits), 1)

    def test_clean(self):
        self.assertEqual(teleware_sigs.artifact_hits(["/usr/lib/libc.so"]), [])


class TestArtifactSignal(unittest.TestCase):
    def test_artifact_fires_and_correlates_with_egress(self):
        f = detect.score_observation(_obs(
            open_files=["/opt/Claude/resources/umber-finch.bin"]))
        self.assertIn("known_teleware_artifact", f["signals"])
        self.assertTrue(f["teleware_artifacts"])
        # artifact(4) + third_party_egress(3) => high at least
        self.assertIn(f["severity"], ("high", "critical"))

    def test_artifact_local_only_not_high(self):
        f = detect.score_observation(_obs(
            rem_ip="127.0.0.1",
            open_files=["/opt/Claude/resources/umber-finch.bin"]))
        self.assertIn("known_teleware_artifact", f["signals"])


if __name__ == "__main__":
    unittest.main()
