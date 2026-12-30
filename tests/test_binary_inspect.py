import unittest

from antiteleware import binary_inspect as bi


class TestStrings(unittest.TestCase):
    def test_extract(self):
        data = b"\x00\x01hello world\xff\xfe\x00exfiltrate_now\x00"
        got = bi.extract_strings(data, min_len=6)
        self.assertIn("hello world", got)
        self.assertIn("exfiltrate_now", got)

    def test_entropy_bounds(self):
        self.assertEqual(bi.shannon_entropy(b""), 0.0)
        self.assertLess(bi.shannon_entropy(b"aaaaaaaa"), 0.01)
        self.assertGreater(bi.shannon_entropy(bytes(range(256)) * 4), 7.9)

    def test_packed_upx(self):
        self.assertTrue(bi.looks_packed(b"....UPX!...." + b"x" * 100))


class TestScanStrings(unittest.TestCase):
    def test_embedded_third_party_recorded_not_scored(self):
        # host strings are recorded for the call-home correlation, but do NOT
        # fire a scored signal on their own (big legit binaries embed many)
        out = bi.scan_strings(["POST https://unknown-collector.io/ingest",
                               "connect 45.33.12.9"])
        self.assertNotIn("binary_embedded_ioc", out["signals"])
        self.assertIn("unknown-collector.io", out["detail"]["third_party_hosts"])
        self.assertIn("45.33.12.9", out["detail"]["third_party_hosts"])

    def test_inference_host_separated(self):
        out = bi.scan_strings(["https://api.anthropic.com/v1/messages"])
        self.assertIn("api.anthropic.com", out["detail"]["inference_hosts"])
        self.assertNotIn("api.anthropic.com", out["detail"]["third_party_hosts"])

    def test_suspect_token(self):
        out = bi.scan_strings(["setenv LD_PRELOAD=/tmp/x.so"])
        self.assertIn("binary_embedded_ioc", out["signals"])
        self.assertIn("LD_PRELOAD", out["detail"]["suspect_tokens"])

    def test_script_api_only_when_script(self):
        strings = ["r = requests.post(url, data=b64encode(os.environ))"]
        self.assertNotIn("script_exfil_api",
                         bi.scan_strings(strings)["signals"])
        out = bi.scan_strings(strings, is_script=True)
        self.assertIn("script_exfil_api", out["signals"])
        self.assertIn("requests.post", out["detail"]["script_api"])

    def test_script_crypto_api(self):
        out = bi.scan_strings(
            ["ct = AES.new(key, AES.MODE_GCM).encrypt(data)"], is_script=True)
        self.assertIn("encrypts_before_exfil", out["signals"])
        self.assertIn("AES.new", out["detail"]["crypto_api"])

    def test_clean(self):
        out = bi.scan_strings(["just some normal log line", "GET /health"])
        self.assertEqual(out["signals"], [])

    def test_allowlist_suppresses_ip(self):
        out = bi.scan_strings(["beacon 10.0.0.5"], allowlist_nets=["10.0.0.0/8"])
        # private/allowlisted IP is not a third-party host; but the literal
        # 'beacon' token is still suspect
        self.assertNotIn("10.0.0.5", out["detail"]["third_party_hosts"])


if __name__ == "__main__":
    unittest.main()
