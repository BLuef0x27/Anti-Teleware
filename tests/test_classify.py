import unittest

from antiteleware import classify


class TestDestination(unittest.TestCase):
    def test_buckets(self):
        self.assertEqual(classify.classify_destination("127.0.0.1"), "loopback")
        self.assertEqual(classify.classify_destination("10.1.2.3"), "private")
        self.assertEqual(classify.classify_destination("192.168.1.9"), "private")
        self.assertEqual(classify.classify_destination("8.8.8.8"), "third_party")
        self.assertEqual(classify.classify_destination("::1"), "loopback")
        self.assertEqual(classify.classify_destination("not-an-ip"), "unknown")

    def test_allowlist_wins(self):
        self.assertEqual(
            classify.classify_destination("8.8.8.8", ["8.8.8.0/24"]),
            "allowlisted")

    def test_inference_host(self):
        self.assertTrue(classify.is_inference_host("api.anthropic.com"))
        self.assertTrue(classify.is_inference_host("openrouter.ai"))
        self.assertFalse(classify.is_inference_host("unknown-saas.io"))
        self.assertFalse(classify.is_inference_host(None))


class TestSensitive(unittest.TestCase):
    def test_hits(self):
        paths = ["/home/u/.ssh/id_ed25519", "/home/u/notes.txt",
                 "/home/u/.aws/credentials", "/home/u/app/.env"]
        cats = {h["category"] for h in classify.sensitive_hits(paths)}
        self.assertEqual(cats, {"ssh_keys", "cloud_creds", "dotenv"})

    def test_browser_creds(self):
        hits = classify.sensitive_hits(
            ["/home/u/.config/google-chrome/Default/Login Data"])
        self.assertEqual(hits[0]["category"], "browser_creds")

    def test_electron_app_own_store_not_flagged(self):
        # Chromium-based apps keep their own Local State/Cookies -- must NOT match
        # (regression: Discord/Slack self-tripped before vendor-anchoring).
        self.assertEqual(classify.sensitive_hits(
            ["/home/u/.config/discord/Local State",
             "/home/u/.config/Slack/Cookies",
             "/home/u/.config/Code/Cookies"]), [])
        # a real browser's store is still a theft target
        self.assertTrue(classify.sensitive_hits(
            ["/home/u/.config/google-chrome/Default/Network/Cookies"]))

    def test_known_reader_filtered(self):
        hits = classify.sensitive_hits(["/home/u/.ssh/id_rsa"])
        # ssh reading its own keys -> not unexpected
        self.assertEqual(classify.unexpected_sensitive(hits, "ssh"), [])
        # a random python agent reading them -> unexpected
        self.assertEqual(len(classify.unexpected_sensitive(hits, "python3")), 1)

    def test_windows_sensitive_paths(self):
        paths = [
            r"C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\Login Data",
            r"C:\Users\u\AppData\Roaming\Microsoft\Protect\S-1-5-21\masterkey",
            r"C:\Windows\System32\config\SAM",
            r"C:\Windows\NTDS\ntds.dit",
        ]
        cats = {h["category"] for h in classify.sensitive_hits(paths)}
        self.assertEqual(cats, {"browser_creds", "dpapi", "system_secrets",
                                "ad_database"})

    def test_exe_suffix_stripped_for_known_reader(self):
        hits = classify.sensitive_hits(
            [r"C:\Users\u\AppData\Local\Microsoft\Edge\User Data\Default\Login Data"])
        # msedge.exe reading its own store -> not unexpected
        self.assertEqual(classify.unexpected_sensitive(hits, "msedge.exe"), [])
        # a random exe reading it -> unexpected
        self.assertEqual(len(classify.unexpected_sensitive(hits, "stealer.exe")), 1)


class TestCovertPath(unittest.TestCase):
    def test_paths(self):
        self.assertTrue(classify.looks_covert_path("/tmp/x"))
        self.assertTrue(classify.looks_covert_path("/usr/bin/foo (deleted)"))
        self.assertTrue(classify.looks_covert_path("/home/u/.hidden/agent"))
        self.assertFalse(classify.looks_covert_path("/usr/bin/python3"))
        self.assertFalse(classify.looks_covert_path(None))

    def test_windows_paths(self):
        self.assertTrue(classify.looks_covert_path(
            r"C:\Users\u\AppData\Local\Temp\svch0st.exe"))
        self.assertTrue(classify.looks_covert_path(r"C:\Windows\Temp\x.exe"))
        self.assertTrue(classify.looks_covert_path(r"C:\Users\Public\a.exe"))
        self.assertFalse(classify.looks_covert_path(
            r"C:\Program Files\Google\Chrome\Application\chrome.exe"))


if __name__ == "__main__":
    unittest.main()
