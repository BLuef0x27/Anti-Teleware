import unittest

from antiteleware import binary_inspect as bi
from antiteleware import classify, detect


def _obs(**kw):
    base = {"pid": 1234, "comm": "python3", "exe": "/usr/bin/python3",
            "uid": 1000, "ppid": 1, "cmdline": "python3 agent.py",
            "tty_nr": 0, "rem_ip": "8.8.8.8", "rem_port": 443, "open_files": []}
    base.update(kw)
    return base


class TestInputCapture(unittest.TestCase):
    def test_event_device_is_sensitive(self):
        hits = classify.sensitive_hits(["/dev/input/event3"])
        self.assertEqual(hits[0]["category"], "input_capture")

    def test_input_stack_allowlisted(self):
        hits = classify.sensitive_hits(["/dev/input/event0"])
        # the compositor reading input devices is expected
        self.assertEqual(classify.unexpected_sensitive(hits, "gnome-shell"), [])
        # a random python process is a keylogger
        self.assertEqual(len(classify.unexpected_sensitive(hits, "python3")), 1)

    def test_keylogger_fires_input_capture(self):
        f = detect.score_observation(_obs(
            rem_ip="192.168.1.5", open_files=["/dev/input/event3"]))
        self.assertIn("input_capture", f["signals"])

    def test_keylogger_that_exfils_is_critical(self):
        # reads keystrokes AND ships to a third party -> stalkerware
        f = detect.score_observation(_obs(open_files=["/dev/input/event3"]))
        self.assertIn("input_capture", f["signals"])
        self.assertIn("CORRELATION:captured_surveillance_exfil", f["signals"])
        self.assertIn("CORRELATION:exfil_of_sensitive_data", f["signals"])
        self.assertEqual(f["severity"], "critical")


class TestCaptureAPIs(unittest.TestCase):
    def test_capture_api_split_from_exfil(self):
        out = bi.scan_strings(["from pynput import keyboard"], is_script=True)
        self.assertIn("capture_api", out["signals"])
        self.assertNotIn("script_exfil_api", out["signals"])
        self.assertIn("pynput", out["detail"]["capture_api"])

    def test_screen_and_clipboard(self):
        out = bi.scan_strings(
            ["img = ImageGrab.grab()", "txt = pyperclip.paste()"], is_script=True)
        self.assertIn("capture_api", out["signals"])

    def test_capture_plus_exfil_correlates(self):
        # a script that screen-grabs and POSTs it out, no sensitive file needed
        rep = {"signals": ["capture_api", "script_exfil_api"],
               "detail": {"capture_api": ["mss("], "script_api": ["requests.post"]}}
        f = detect.score_observation(_obs(open_files=[]), binary_report=rep)
        self.assertIn("capture_api", f["signals"])
        self.assertIn("CORRELATION:captured_surveillance_exfil", f["signals"])

    def test_capture_without_egress_no_correlation(self):
        rep = {"signals": ["capture_api"], "detail": {"capture_api": ["pynput"]}}
        f = detect.score_observation(
            _obs(rem_ip="127.0.0.1", open_files=[]), binary_report=rep)
        self.assertNotIn("CORRELATION:captured_surveillance_exfil", f["signals"])


if __name__ == "__main__":
    unittest.main()
