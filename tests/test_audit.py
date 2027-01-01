import unittest

from antiteleware import audit_linux as al

# a realistic openat event: python3 reads an ssh key (success), then a benign one
LOG = (
    'type=SYSCALL msg=audit(1735689600.123:456): arch=c000003e syscall=257 '
    'success=yes exit=3 a0=ffffff9c items=1 ppid=1 pid=4242 auid=1000 uid=1000 '
    'comm="python3" exe="/usr/bin/python3" key="anti_teleware_sensitive"\n'
    'type=CWD msg=audit(1735689600.123:456): cwd="/home/u"\n'
    'type=PATH msg=audit(1735689600.123:456): item=0 name="/home/u/.ssh/id_ed25519" '
    'inode=123 dev=fd:00 mode=0100600\n'
    # ssh itself reading its own key -> allowlisted, must NOT be returned
    'type=SYSCALL msg=audit(1735689601.000:457): syscall=257 success=yes pid=99 '
    'comm="ssh" exe="/usr/bin/ssh"\n'
    'type=PATH msg=audit(1735689601.000:457): item=0 name="/home/u/.ssh/id_rsa"\n'
    # a failed open -> ignored
    'type=SYSCALL msg=audit(1735689602.000:458): syscall=257 success=no pid=5 '
    'comm="python3" exe="/usr/bin/python3"\n'
    'type=PATH msg=audit(1735689602.000:458): item=0 name="/home/u/.aws/credentials"\n'
)


class TestParse(unittest.TestCase):
    def test_sensitive_open_attributed(self):
        evs = al.parse_sensitive_opens(LOG)
        self.assertEqual(len(evs), 1)
        e = evs[0]
        self.assertEqual(e["pid"], 4242)
        self.assertEqual(e["comm"], "python3")
        self.assertEqual(e["category"], "ssh_keys")
        self.assertEqual(e["path"], "/home/u/.ssh/id_ed25519")

    def test_allowlisted_reader_excluded(self):
        # ssh reading its own key is not flagged
        self.assertTrue(all(e["comm"] != "ssh" for e in al.parse_sensitive_opens(LOG)))

    def test_failed_open_excluded(self):
        self.assertTrue(all("credentials" not in e["path"]
                            for e in al.parse_sensitive_opens(LOG)))

    def test_hex_encoded_name(self):
        # auditd hex-encodes names with odd chars: "/tmp/a b" keyed path
        hexname = "/home/u/.ssh/id_ed25519".encode().hex()
        log = ('type=SYSCALL msg=audit(1735689600.1:9): syscall=257 success=yes '
               'pid=7 comm="node" exe="/usr/bin/node"\n'
               f'type=PATH msg=audit(1735689600.1:9): item=0 name={hexname}\n')
        evs = al.parse_sensitive_opens(log)
        self.assertEqual(evs[0]["path"], "/home/u/.ssh/id_ed25519")


class TestWindow(unittest.TestCase):
    def test_recent_opens_by_pid_window(self):
        # event ts 1735689600; now just after -> in window; far future -> out
        m = al.recent_opens_by_pid(window_seconds=60, now=1735689600.5, text=LOG)
        self.assertIn(4242, m)
        self.assertIn("/home/u/.ssh/id_ed25519", m[4242])
        self.assertNotIn(99, m)  # ssh allowlisted
        m2 = al.recent_opens_by_pid(window_seconds=60, now=1735690000.0, text=LOG)
        self.assertEqual(m2, {})  # all events older than the window

    def test_unreadable_log_is_graceful(self):
        self.assertEqual(al.recent_opens_by_pid(text=""), {})


if __name__ == "__main__":
    unittest.main()
