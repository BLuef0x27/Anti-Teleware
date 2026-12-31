import unittest

from antiteleware import crypto


class TestCryptoSignals(unittest.TestCase):
    def test_openssl_enc(self):
        self.assertEqual(
            crypto.crypto_signals("openssl", "openssl enc -aes-256-cbc -in d -out d.enc"),
            ["crypto_staging"])

    def test_gpg_symmetric(self):
        self.assertEqual(
            crypto.crypto_signals("gpg", "gpg -c secrets.tar"), ["crypto_staging"])
        self.assertEqual(
            crypto.crypto_signals("gpg", "gpg --encrypt -r x secrets.tar"),
            ["crypto_staging"])

    def test_age_always(self):
        self.assertEqual(crypto.crypto_signals("age", "age -r x -o out d"),
                         ["crypto_staging"])

    def test_7z_password(self):
        self.assertEqual(crypto.crypto_signals("7z", "7z a -pPASS a.7z loot/"),
                         ["crypto_staging"])

    def test_zip_encrypt(self):
        self.assertEqual(crypto.crypto_signals("zip", "zip -e out.zip loot"),
                         ["crypto_staging"])

    def test_rclone_crypt(self):
        self.assertEqual(crypto.crypto_signals("rclone", "rclone copy loot crypt:remote"),
                         ["crypto_staging"])

    def test_benign_openssl_and_zip_not_flagged(self):
        # openssl generating a key, plain zip without encryption -> no signal
        self.assertEqual(crypto.crypto_signals("openssl", "openssl genrsa 2048"), [])
        self.assertEqual(crypto.crypto_signals("zip", "zip -r out.zip dir"), [])
        self.assertEqual(crypto.crypto_signals("gpg", "gpg --verify sig"), [])
        self.assertEqual(crypto.crypto_signals("tar", "tar czf a.tgz dir"), [])

    def test_certutil_encode(self):
        self.assertEqual(
            crypto.crypto_signals("certutil.exe", "certutil -encode loot.bin loot.b64"),
            ["crypto_staging"])
        self.assertEqual(
            crypto.crypto_signals("certutil.exe", "certutil -hashfile x.exe SHA256"),
            [])

    def test_cipher_encrypt(self):
        self.assertEqual(crypto.crypto_signals("cipher.exe", "cipher /e C:\\loot"),
                         ["crypto_staging"])

    def test_windows_openssl_exe(self):
        self.assertEqual(
            crypto.crypto_signals("openssl.exe", r"C:\t\openssl.exe enc -aes-256-cbc -in d"),
            ["crypto_staging"])

    def test_maps_crypto_libs(self):
        maps = ("7f0a 00:00 /usr/lib/x86_64-linux-gnu/libsodium.so.23\n"
                "7f0b 00:00 /usr/lib/x86_64-linux-gnu/libssl.so.3\n")
        libs = crypto.maps_crypto_libs(maps)
        self.assertIn("libsodium", libs)
        self.assertNotIn("libssl", libs)  # TLS lib excluded by design


if __name__ == "__main__":
    unittest.main()
