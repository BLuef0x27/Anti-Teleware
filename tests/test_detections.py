"""Lightweight, dependency-free structural lint of the detections/ rule pack.

Not a full Sigma/Suricata engine (the repo is stdlib-only, no pyyaml) -- it just
guards against obviously broken rule files: required Sigma keys present, Suricata
rules have a sid and balanced parens.
"""
import glob
import os
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..", "detections")


class TestSigma(unittest.TestCase):
    def test_sigma_rules_have_required_keys(self):
        files = glob.glob(os.path.join(ROOT, "sigma", "*.yml"))
        self.assertTrue(files, "no sigma rules found")
        for f in files:
            text = open(f).read()
            for key in ("title:", "logsource:", "detection:", "condition:", "level:"):
                self.assertIn(key, text, f"{os.path.basename(f)} missing {key}")


class TestSuricata(unittest.TestCase):
    def test_suricata_rules_well_formed(self):
        files = glob.glob(os.path.join(ROOT, "suricata", "*.rules"))
        self.assertTrue(files, "no suricata rules found")
        for f in files:
            for i, line in enumerate(open(f), 1):
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                self.assertEqual(line.count("("), line.count(")"),
                                 f"{os.path.basename(f)}:{i} unbalanced parens")
                self.assertIn("sid:", line,
                              f"{os.path.basename(f)}:{i} rule without sid")


if __name__ == "__main__":
    unittest.main()
