import unittest

from antiteleware import proc_linux

# a real-shaped /proc/net/tcp body (header + two rows)
TCP = """  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000    0        0 12345 1 0000 100 0 0 10 0
   1: 0100A8C0:C9D2 08080808:01BB 01 00000000:00000000 00:00000000 00000000 1000        0 55512 1 0000 20 4 30 10 -1
"""

TCP6 = """  sl  local_address                         remote_address                        st ... inode
   0: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 99887 1 ... 0
"""

STAT = "4242 (my agent (x)) S 1 4242 4242 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 999 0 0"


class TestParsers(unittest.TestCase):
    def test_tcp_v4(self):
        conns = proc_linux.parse_tcp_table(TCP)
        # row 0 is LISTEN (0A) -> dropped; row 1 is ESTABLISHED
        self.assertEqual(len(conns), 1)
        c = conns[0]
        self.assertEqual(c["local_ip"], "192.168.0.1")
        self.assertEqual(c["rem_ip"], "8.8.8.8")
        self.assertEqual(c["rem_port"], 443)
        self.assertEqual(c["state"], "ESTABLISHED")
        self.assertEqual(c["inode"], "55512")

    def test_tcp_v6_loopback(self):
        conns = proc_linux.parse_tcp_table(TCP6, ipv6=True)
        # LISTEN only -> dropped
        self.assertEqual(conns, [])

    def test_stat_handles_parens_in_comm(self):
        got = proc_linux.parse_stat(STAT)
        self.assertEqual(got["ppid"], 1)
        self.assertEqual(got["tty_nr"], 0)

    def test_status_uid(self):
        uid = proc_linux.parse_status_uid("Name:\tx\nUid:\t1000\t1000\t1000\t1000\n")
        self.assertEqual(uid, 1000)


if __name__ == "__main__":
    unittest.main()
