#!/usr/bin/env python3
"""Unit tests for tools/pair.py that need no network. Same addresses as NetTest.kt: the
app and the installer must choose the same address for a phone.

    python3 -I tools/test/test_pair.py
"""
import importlib.util
import ipaddress
import os
import subprocess
import sys
import unittest

here = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("pair", os.path.join(here, "..", "pair.py"))
P = importlib.util.module_from_spec(spec)
spec.loader.exec_module(P)

LL = "fe80::445b:9bff:fe36:628a"
STABLE = "fd6c:5c93:23:1f7e:445b:9bff:fe36:628a"       # shares the link-local interface id
TEMP_A = "fd6c:5c93:23:1f7e:71dd:8575:3a54:10d4"       # random (privacy)
TEMP_B = "fd6c:5c93:23:1f7e:ffc0:a838:3bd4:f22"


class StableAddress(unittest.TestCase):
    def test_stable_ula_is_chosen(self):
        self.assertEqual(P.stable_address("192.168.86.14", [TEMP_A, TEMP_B, LL, STABLE], 7777),
                         "[%s]:7777" % STABLE)

    def test_order_does_not_matter(self):
        self.assertEqual(P.stable_address("192.168.86.14", [STABLE, LL, TEMP_B, TEMP_A], 7777),
                         "[%s]:7777" % STABLE)

    def test_no_match_means_ipv4_never_a_temporary(self):
        for v6 in ([LL, TEMP_A, TEMP_B], [], [TEMP_A], [LL]):
            self.assertEqual(P.stable_address("192.168.86.14", v6, 7777), "192.168.86.14:7777")

    def test_global_address_is_never_offered(self):
        # The app serves only LAN peers; a global address would be refused as "internet".
        self.assertEqual(P.stable_address("192.168.86.14", [LL, "2001:db8:1:2:445b:9bff:fe36:628a"], 7777),
                         "192.168.86.14:7777")

    def test_garbage_is_ignored(self):
        self.assertEqual(P.stable_address("10.0.0.2", ["not-an-address", LL], 7777), "10.0.0.2:7777")

    def test_split_addr(self):
        self.assertEqual(P.split_addr("1.2.3.4:7777"), ("1.2.3.4", 7777))
        self.assertEqual(P.split_addr("[fd00::1]:7777"), ("fd00::1", 7777))


class ProtocolQr(unittest.TestCase):
    """qr-v1: the same vectors as QrPairingTest.kt."""
    key = bytes.fromhex("0000001365636473612d736861322d6e69737470323536000000086e6973747032353600000041"
                        "040102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
                        "2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40")
    np_, nh, nc, nq = bytes(range(32)), bytes(range(32, 64)), bytes(range(64, 96)), bytes(range(128, 160))
    d = bytes.fromhex("00000000000000000000ffffc0a801141e61")
    st = bytes.fromhex("fd6c5c9300231f7e445b9bfffe36628a1e61")
    secret = bytes(range(100, 116))

    def test_vectors(self):
        self.assertEqual(P.qr_hello(self.secret).hex(), "31f4cea57d62d633c97c53e9d334977711d78786b42dd0284f6e366000e1a4e4")
        self.assertEqual(P.qr_hello_reply_mac(self.secret, self.nq, self.nc).hex(), "a4547293a70d9c16047a8932dc6314c3febe25fddd315bd34859a459226b52d0")
        self.assertEqual(P.qr_commit_mac(self.secret, self.nh, self.nc, self.d).hex(), "9c9912bdfd7aadba73ad7120151aa9ad69836e4ca744056ae7d932dc51a3a87f")
        self.assertEqual(P.qr_phone_mac(self.secret, self.nh, self.nc, self.key, self.np_, self.d, self.st).hex(),
                         "bec2517a399f3d3b4ef3810c65762e4979989e63e9827a797b0cdd796b1e8983")
        self.assertEqual(P.qr_done_mac(self.secret, self.nh, self.key).hex(), "85497f963bbac992724f61dc216216d337c3bf7d00a0a27b2367e99e0229f2d9")

    def test_secret_text(self):
        self.assertEqual(P.qr_secret("ZGVmZ2hpamtsbW5vcHFycw\n"), self.secret)
        for bad in ("", "ZGVmZ2hpamtsbW5vcHFyc", "ZGVmZ2hpamtsbW5vcHFycwA", "ZGVmZ2hpamtsbW5vcHFyct",
                    "ZGVmZ2hpamtsbW5vcHFycw==", "+GVmZ2hpamtsbW5vcHFycw", " " * 22, "x" * 200):
            self.assertIsNone(P.qr_secret(bad), bad)

    def test_hello_needs_a_proof_not_just_success(self):
        """A device that answers every hello with SUCCESS, or with a proof under another secret,
        is not 'the phone that scanned'."""
        class Liar:
            def __init__(self, reply): self.reply = reply
            def ext(self, name, payload, limit=4096): return self.reply(payload)
        s = self.secret
        def honest(payload):
            tag, o = P.take(payload, 0)
            nq, _ = P.take(payload, o)
            return P.s(self.nc) + P.s(P.qr_hello_reply_mac(s, nq, self.nc)) if tag == P.qr_hello(s) else None
        self.assertEqual(P.qr_hello_on(Liar(honest), s), self.nc)
        for lie in (lambda p: b"", lambda p: P.s(self.nc), lambda p: P.s(self.nc) + P.s(bytes(32)),
                    lambda p: P.s(self.nc) + P.s(P.qr_hello_reply_mac(bytes(16), P.take(p, P.take(p, 0)[1])[0], self.nc)),
                    lambda p: P.s(self.nc[:31]) + P.s(bytes(32)), lambda p: b"\x00\x00"):
            self.assertIsNone(P.qr_hello_on(Liar(lie), s))


class ProtocolV4(unittest.TestCase):
    """Tailnet addresses in the pairing: the same vectors as PairingV4Test.kt and TailnetTest.kt."""
    key, np_, nh, nc = ProtocolQr.key, ProtocolQr.np_, ProtocolQr.nh, ProtocolQr.nc
    d, st, secret = ProtocolQr.d, ProtocolQr.st, ProtocolQr.secret
    host = bytes.fromhex("04b80a6328f448a8796d12339d9c16f4f7c057ba2c7684b396f55b7b95ae6d933c"
                         "4e308f4b1237f4d7d3798f8c1a834debefacfb70c020e5b2c970916b667e85a8")
    th = bytes.fromhex("000000046440000a00000010fd7a115ca1e000000000000000000010")
    tp = bytes.fromhex("000000046440001400000010fd7a115ca1e000000000000000000020")

    def test_vectors(self):
        self.assertEqual(P.commitment_v4(self.key, self.np_, self.d, self.st, self.tp).hex(),
                         "aacd0beb6ae03a37ac2c17e6be521e04e1022a605c63906de3b23fe7e10c0f41")
        self.assertEqual(P.commitment_v4(self.key, self.np_, self.d, self.st, b"").hex(),
                         "96d3e2aca4bbf0423ec9f83c56c45315ac1f5d18c7e388ae43d6203b6101c918")
        self.assertEqual(P.code_v4(self.key, self.np_, self.nh, self.d, self.st, self.host, self.th, self.tp), "029614")
        self.assertEqual(P.code_v4(self.key, self.np_, self.nh, self.d, self.st, b"", self.th, b""), "099822")
        self.assertEqual(P.code_v4(self.key, self.np_, self.nh, self.d, self.st, self.host, b"", b""), "144655")
        self.assertEqual(P.qr_commit_mac_v4(self.secret, self.nh, self.nc, self.d, self.host, self.th).hex(),
                         "19d39d6e2e68b8a97b1513836de201d81ffd9ecc2ecf88dd33d0e5ef23b47fcf")
        self.assertEqual(P.qr_phone_mac_v4(self.secret, self.nh, self.nc, self.key, self.np_, self.d, self.st, self.tp).hex(),
                         "6b9ec8d47487602115327f172fafdead9862dd33af777bc16fa5b7864e81fe73")

    def test_tailnet_self(self):
        self.assertEqual(P.tailnet_self("100.64.0.10,fd7a:115c:a1e0::10"), self.th)
        self.assertEqual(P.tailnet_self("fd7a:115c:a1e0::10,100.64.0.10"), self.th)
        self.assertEqual(P.tailnet_self("100.127.255.255"), P.s(bytes([100, 127, 255, 255])))
        for bad in ("", ",", "100.64.0.10,", " 100.64.0.10", "100.64.0.10 fd7a:115c:a1e0::10", "100.64.0.10,100.64.0.11",
                    "100.64.0.10,100.64.0.10", "100.63.255.255", "100.128.0.0", "192.0.2.1", "fd00::1", "fd7a:115c:a1e1::1",
                    "fd7a:115c:a1e0::10%tailscale0", "100.64.0.10/32", "box.example.ts.net", "::ffff:100.64.0.10",
                    "100.64.0.10,fd7a:115c:a1e0::10,fd7a:115c:a1e0::11"):
            self.assertRaises(ValueError, P.tailnet_self, bad)

    def test_only_the_one_encoding_decodes(self):
        v4, v6 = self.th[:8], self.th[8:]
        for good in (b"", v4, v6, self.th, self.tp):
            self.assertEqual(P.tailnet_encode(P.tailnet_decode(good)), good)
        self.assertEqual([str(a) for a in P.tailnet_decode(self.th)], ["100.64.0.10", "fd7a:115c:a1e0::10"])
        for bad in (v6 + v4, v4 + v4, v4 + P.s(bytes([100, 64, 0, 11])), v6 + v6, self.th + b"\0", self.th + bytes(4), self.th[:-1],
                    P.s(bytes([192, 0, 2, 1])), P.s(ipaddress.ip_address("fd00::1").packed), P.s(bytes([100, 64, 0])),
                    P.s(ipaddress.ip_address("::ffff:100.64.0.10").packed), b"\0\0\0\4"):
            self.assertRaises(ValueError, P.tailnet_decode, bad)

    def test_bad_options_exit_2_before_the_phone_is_dialled(self):
        # Port 1 on loopback would be refused at once with exit 1 if it were dialled.
        for extra in (["--tailnet-self", "192.0.2.1"], ["--tailnet-self", ""], ["--tailnet-self", "100.64.0.10,100.64.0.11"],
                      ["--tailnet-out", "/nonexistent/x"]):
            r = subprocess.run([sys.executable, "-I", os.path.join(here, "..", "pair.py"), "pair", "--phone", "127.0.0.1:1"] + extra,
                               capture_output=True, text=True, timeout=30)
            self.assertEqual((r.returncode, r.stdout), (2, ""), (extra, r.stderr))


class ProtocolV2(unittest.TestCase):
    """The same vectors as PairingTest.kt: the phone and this computer must agree byte for byte."""
    key = bytes.fromhex("0000001365636473612d736861322d6e69737470323536000000086e6973747032353600000041"
                        "040102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
                        "2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40")
    np_, nh = bytes(range(32)), bytes(range(32, 64))
    d = bytes.fromhex("00000000000000000000ffffc0a801141e61")
    st = bytes.fromhex("fd6c5c9300231f7e445b9bfffe36628a1e61")

    def test_vectors(self):
        self.assertEqual(P.commitment(self.key, self.np_, self.d, self.st).hex(),
                         "c37c3aedabc70facaf31d565dcc8c9748644785dd89bec2d40c61b35cddd492c")
        self.assertEqual(P.code(self.key, self.np_, self.nh, self.d, self.st), "397004")
        self.assertEqual(P.code(self.key, self.np_, bytes(32), self.d, self.st), "303376")
        self.assertEqual(P.code(self.key, self.np_, self.nh, self.d, self.d), "238409")

    def test_endpoints(self):
        self.assertEqual(P.endpoint(("192.168.1.20", 7777)), self.d)
        self.assertEqual(P.endpoint(("::ffff:192.168.1.20", 7777)), self.d)   # dual-stack spelling
        self.assertEqual(P.endpoint((STABLE, 7777, 0, 0)), self.st)
        self.assertEqual(P.endpoint(("fe80::1%eth0", 7777, 0, 2)), P.endpoint(("fe80::1", 7777)))
        self.assertEqual(P.endpoint_text(self.d), "192.168.1.20:7777")
        self.assertEqual(P.endpoint_text(self.st), "[%s]:7777" % STABLE)

    def test_only_lan_literals_are_kept(self):
        ok = [("192.168.1.2", 7777), ("10.1.2.3", 7777), ("172.16.0.1", 7777), (STABLE, 7777), ("127.0.0.1", 7781), ("::1", 7791)]
        bad = [("8.8.8.8", 7777), ("100.64.0.1", 7777), ("169.254.1.1", 7777), (LL, 7777),
               ("2001:db8::1", 7777), ("192.168.1.2", 0)]
        for a in ok:
            self.assertTrue(P.keepable(P.endpoint(a)), a)
        for a in bad:
            self.assertFalse(P.keepable(P.endpoint(a)), a)

    def test_discovery_answers_are_display_text(self):
        self.assertEqual(P.display_name("Pixel\n1) 10.0.0.66:7777\x1b[2J"), "Pixel1) 10.0.0.66:7777[2J")
        self.assertFalse(P.plausible("127.0.0.1:7777"))
        self.assertFalse(P.plausible("8.8.8.8:7777"))
        self.assertTrue(P.plausible("192.168.1.250:7777"))


if __name__ == "__main__":
    unittest.main()
