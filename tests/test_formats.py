import json
import unittest

from antiteleware import formats

FINDING = {
    "schema": "anti-teleware/finding/v1", "pid": 4242, "comm": "python3",
    "exe": "/tmp/.x/agent", "uid": 1000, "ppid": 1,
    "destination": {"ip": "45.33.12.9", "port": 443, "host": "collector.io",
                    "party": "third_party"},
    "sensitive_access": [{"path": "/home/u/.ssh/id_ed25519", "category": "ssh_keys"}],
    "signals": ["third_party_egress", "sensitive_access", "input_capture",
                "CORRELATION:exfil_of_sensitive_data"],
    "score": 13, "severity": "critical", "observed_at": "2027-01-01T18:00:00+00:00",
}


class TestAttack(unittest.TestCase):
    def test_technique_mapping(self):
        t = formats.techniques(FINDING)
        self.assertIn("T1048", t)          # third_party_egress
        self.assertIn("T1005", t)          # sensitive_access
        self.assertIn("T1056.001", t)      # input_capture (keylogging)
        self.assertEqual(t, sorted(t))     # deduped + sorted

    def test_rule_id_uses_correlation(self):
        self.assertEqual(formats.rule_id(FINDING),
                         "anti-teleware.exfil_of_sensitive_data")


class TestEcs(unittest.TestCase):
    def test_shape(self):
        d = formats.to_ecs(FINDING)
        self.assertEqual(d["event"]["kind"], "alert")
        self.assertEqual(d["destination"]["ip"], "45.33.12.9")
        self.assertEqual(d["process"]["pid"], 4242)
        self.assertEqual(d["event"]["risk_score"], 13)
        self.assertIn({"id": "T1056.001"}, d["threat"]["technique"])
        json.dumps(d)  # must serialise


class TestCef(unittest.TestCase):
    def test_header_and_ext(self):
        line = formats.to_cef(FINDING)
        self.assertTrue(line.startswith("CEF:0|Anti-Teleware|anti-teleware|"))
        self.assertIn("dst=45.33.12.9", line)
        self.assertIn("dpt=443", line)
        self.assertIn("spid=4242", line)
        self.assertEqual(line.count("|"), 7 + 0)  # 7 header bars, ext has none


class TestVantage(unittest.TestCase):
    def test_alert_shape_matches_schema(self):
        a = formats.to_vantage_alert(FINDING)
        # fields vantage-soc analyst.schema.Alert.from_dict requires
        for key in ("rule_id", "severity", "data_type", "entities", "window"):
            self.assertIn(key, a)
        self.assertEqual(a["window"], {"start": FINDING["observed_at"],
                                       "end": FINDING["observed_at"]})
        types = {e["type"] for e in a["entities"]}
        self.assertTrue(types <= {"ip", "user", "account", "domain"})
        self.assertIn({"type": "ip", "value": "45.33.12.9"}, a["entities"])
        self.assertIn("T1005", a["mitre"])
        self.assertEqual(a["matched_docs"][0]["pid"], 4242)
        json.dumps(a)


if __name__ == "__main__":
    unittest.main()
