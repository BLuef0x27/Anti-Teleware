import unittest

from antiteleware import collect_windows as cw
from antiteleware import detect

# shape ConvertTo-Json emits (lists; a single row would be a bare object -> the
# parser's _as_list handles both)
SAMPLE = {
    "conns": [
        {"OwningProcess": 4242, "State": "Established",
         "RemoteAddress": "45.33.12.9", "RemotePort": 443,
         "LocalAddress": "10.0.0.5", "LocalPort": 51515},
        {"OwningProcess": 900, "State": "Established",
         "RemoteAddress": "::ffff:8.8.8.8", "RemotePort": 53,
         "LocalAddress": "::", "LocalPort": 5000},
        {"OwningProcess": 5, "State": "Listen",
         "RemoteAddress": "0.0.0.0", "RemotePort": 0,
         "LocalAddress": "0.0.0.0", "LocalPort": 445},
    ],
    "procs": [
        {"ProcessId": 4242, "Name": "powershell.exe",
         "ExecutablePath": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
         "CommandLine": r"powershell -nop -w hidden -enc ZQBj",
         "ParentProcessId": 1, "SessionId": 0},
        {"ProcessId": 900, "Name": "svchost.exe",
         "ExecutablePath": r"C:\Windows\System32\svchost.exe",
         "CommandLine": r"svchost.exe -k NetworkService", "ParentProcessId": 1,
         "SessionId": 0},
    ],
}


class TestParseSnapshot(unittest.TestCase):
    def test_joins_and_filters(self):
        obs = cw.parse_snapshot(SAMPLE)
        # listener (0.0.0.0) dropped; two established remain
        self.assertEqual(len(obs), 2)
        by_pid = {o["pid"]: o for o in obs}
        self.assertIn(4242, by_pid)
        o = by_pid[4242]
        self.assertEqual(o["comm"], "powershell.exe")
        self.assertEqual(o["rem_ip"], "45.33.12.9")
        self.assertEqual(o["rem_port"], 443)
        self.assertEqual(o["tty_nr"], 0)          # session 0 -> covert_background-eligible
        self.assertTrue(o["exe"].endswith("powershell.exe"))

    def test_ipv4_mapped_cleaned(self):
        o = {x["pid"]: x for x in cw.parse_snapshot(SAMPLE)}[900]
        self.assertEqual(o["rem_ip"], "8.8.8.8")

    def test_single_row_not_list(self):
        # ConvertTo-Json collapses a one-element array to a bare object
        data = {"conns": {"OwningProcess": 7, "State": "Established",
                          "RemoteAddress": "1.2.3.4", "RemotePort": 80},
                "procs": {"ProcessId": 7, "Name": "x.exe",
                          "ExecutablePath": r"C:\x.exe", "CommandLine": "x",
                          "ParentProcessId": 1, "SessionId": 1}}
        obs = cw.parse_snapshot(data)
        self.assertEqual(len(obs), 1)
        self.assertEqual(obs[0]["rem_ip"], "1.2.3.4")
        self.assertEqual(obs[0]["tty_nr"], -1)

    def test_observation_scores_through_detect(self):
        # a session-0 powershell talking to a public IP is at least medium
        o = {x["pid"]: x for x in cw.parse_snapshot(SAMPLE)}[4242]
        f = detect.score_observation(o)
        self.assertIn("third_party_egress", f["signals"])
        self.assertIn("covert_background", f["signals"])


if __name__ == "__main__":
    unittest.main()
