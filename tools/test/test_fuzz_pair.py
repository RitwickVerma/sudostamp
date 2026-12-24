#!/usr/bin/env python3
"""Fuzz and property tests for tools/pair.py and the --phone check of tools/install.sh.

    python3 -I tools/test/test_fuzz_pair.py

Standard library only. Everything that reads bytes a neighbour on the LAN (or the phone, or an
impostor in its place) can choose is fed seeded random input and valid input damaged the way a
hostile peer would: compression-pointer loops, depth-limit chains, truncated records, count and
length lies, one-byte socket reads, bit flips in every field of an honest pairing.

Properties, per call and under a hard time limit (a hang is a failure, not a slow test):

  * read_name / parse / the Agent frame readers raise only what their callers catch
    (ValueError, struct.error, IndexError for mDNS; OSError incl. ConnectionError, ValueError
    for the agent) -- nothing else escapes, and nothing reads more than the length it validated;
  * cmd_pair never prints a key line (nothing is pinned) unless the phone's answer is exactly the
    honest one: every single-field corruption, wrong address, wrong code or refused step fails closed;
  * discovery answers that reach the screen or `install.sh` are display text: printable ASCII,
    one line, bounded, and only plausible LAN addresses;
  * need_phone, the --phone check in install.sh (run in a subshell, no root needed), accepts
    exactly "IPv4:port" and "[IPv6]:port" with a canonical port 1-65535 and nothing else.

Size: SUDOSTAMP_FUZZ_ITERATIONS (default 20000) cases per property; SUDOSTAMP_FUZZ_SEED replays.
The bash-driven property runs iterations/100 cases (min 200): each is a process.
"""
import base64
import contextlib
import importlib.util
import io
import ipaddress
import os
import random
import re
import signal
import socket
import struct
import subprocess
import sys
import time
import unittest

here = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("pair", os.path.join(here, "..", "pair.py"))
P = importlib.util.module_from_spec(spec)
spec.loader.exec_module(P)
INSTALL = os.path.join(here, "..", "install.sh")

ITER = int(os.environ.get("SUDOSTAMP_FUZZ_ITERATIONS") or 20000)
SEED = int(os.environ.get("SUDOSTAMP_FUZZ_SEED") or 0x5D057A)
# What pair.parse's callers (via_mdns) tolerate: anything else escaping would end discovery.
MDNS_OK = (ValueError, struct.error, IndexError)
# What cmd_pair and the stable-address probe catch.
AGENT_OK = (OSError, ValueError)          # ConnectionError is an OSError


class Hang(Exception):
    pass


@contextlib.contextmanager
def deadline(seconds=2.0):
    """A call that does not return in `seconds` fails with Hang (no infinite loop gets through)."""
    def fire(signum, frame):
        raise Hang("no result in %.1f s" % seconds)
    old = signal.signal(signal.SIGALRM, fire)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


def rng(salt):
    return random.Random(SEED * 1000003 + salt)


def cases(name, salt, n, body):
    """Runs body(i, r) n times; a failure names the seed and iteration to replay."""
    r = rng(salt)
    t0 = time.time()
    for i in range(n):
        try:
            body(i, r)
        except Exception as e:                                    # noqa: BLE001 (report anything)
            raise AssertionError("%s: seed=%d iteration=%d of %d: %r (replay: SUDOSTAMP_FUZZ_SEED=%d)"
                                 % (name, SEED, i, n, e, SEED)) from e
    print("fuzz %s: %d cases, seed %d, %.1fs" % (name, n, SEED, time.time() - t0), file=sys.stderr)


def rbytes(r, n):
    return bytes(r.getrandbits(8) for _ in range(n))


def flip(b, r):
    if not b:
        return b
    i = r.randrange(len(b))
    return b[:i] + bytes([b[i] ^ (1 << r.randrange(8))]) + b[i + 1:]


# ------------------------------------------------------------------ mDNS messages

def header(an=0, ns=0, ar=0, qd=0):
    return struct.pack(">HHHHHH", 0, 0x8400, qd, an, ns, ar)


def rr(name, rtype, rdata, cls=1, ttl=120):
    return name + struct.pack(">HHIH", rtype, cls, ttl, len(rdata)) + rdata


def valid_response(r):
    """What a phone announces: PTR (service -> instance), SRV, A and AAAA, with the instance
    name once as a pointer."""
    inst_label = bytes(r.choice(b"Pixel 9 ab-_") for _ in range(r.randrange(1, 20)))
    inst = bytes([len(inst_label)]) + inst_label + P.qname(P.SERVICE)
    host = P.qname("phone-%d.local." % r.randrange(100))
    ptr = rr(P.qname(P.SERVICE), 12, inst)
    inst_at = 12 + len(P.qname(P.SERVICE)) + 10
    srv_name = struct.pack(">H", 0xC000 | inst_at) if r.random() < 0.5 else inst
    srv = rr(srv_name, 33, struct.pack(">HHH", 0, 0, r.choice([7777, 7781, 1, 65535])) + host)
    a = rr(host, 1, bytes([192, 168, r.randrange(256), r.randrange(1, 255)]))
    aaaa = rr(host, 28, bytes([0xFD]) + rbytes(r, 15))
    return header(an=2, ar=2) + ptr + srv + a + aaaa


LIES16 = (0, 1, 0xFF, 0x100, 0x7FFF, 0x8000, 0xFFFF)


def damage(r, msg):
    k = r.randrange(9)
    if k == 0:
        return msg[:r.randrange(len(msg) + 1)]                              # truncated record
    if k == 1:
        return flip(flip(msg, r), r)
    if k == 2 and len(msg) >= 12:                                           # count lies
        o = 4 + 2 * r.randrange(4)
        return msg[:o] + struct.pack(">H", r.choice(LIES16)) + msg[o + 2:]
    if k == 3 and len(msg) > 14:                                            # a length or pointer lie
        o = r.randrange(12, len(msg) - 1)
        return msg[:o] + struct.pack(">H", r.choice(LIES16) | (0xC000 if r.random() < 0.6 else 0)) + msg[o + 2:]
    if k == 4:
        return msg + rbytes(r, r.randrange(1, 40))
    if k == 5 and len(msg) > 13:                                            # self / backward pointer at a name
        o = r.randrange(12, len(msg) - 1)
        return msg[:o] + struct.pack(">H", 0xC000 | r.randrange(0, o + 2)) + msg[o + 2:]
    if k == 6:
        return rbytes(r, r.randrange(0, 120))
    if k == 7:
        return header(an=r.choice(LIES16), ns=r.choice(LIES16), ar=r.choice(LIES16), qd=r.choice(LIES16)) + msg[12:]
    return msg[:12] + rbytes(r, r.randrange(1, 60))


class Fuzz(unittest.TestCase):

    def setUp(self):
        # plausible() asks the resolver for this host's own addresses; tests must not.
        self._own = P.own_addresses
        P.own_addresses = lambda: set()

    def tearDown(self):
        P.own_addresses = self._own

    # -------------------------------------------------------------- read_name

    def test_read_name_loops_and_depth_limit(self):
        self_loop = header() + b"\xc0\x0c"
        with deadline():
            self.assertRaises(ValueError, P.read_name, self_loop, 12)
        two = header() + b"\xc0\x0e\xc0\x0c"                                # 12 -> 14 -> 12
        with deadline():
            self.assertRaises(ValueError, P.read_name, two, 12)
        # A chain of k pointers ending in a name resolves up to the depth limit and no further.
        for k in range(0, 16):
            msg = header()
            for j in range(k):
                msg += struct.pack(">H", 0xC000 | (12 + 2 * (j + 1)))
            msg += P.qname("ok.local.")
            with deadline():
                if k <= 10:
                    self.assertEqual(P.read_name(msg, 12)[0], "ok.local.", k)
                else:
                    self.assertRaises(ValueError, P.read_name, msg, 12)

    def test_read_name_random_and_mutated(self):
        def body(i, r):
            msg = rbytes(r, r.randrange(0, 80)) if r.random() < 0.5 else damage(r, valid_response(r))
            o = r.randrange(0, len(msg) + 2)
            try:
                with deadline():
                    name, end = P.read_name(msg, o)
            except (ValueError, struct.error):
                return
            self.assertTrue(name.endswith("."), name)
            self.assertTrue(o < end <= len(msg), (o, end, len(msg)))
            # Bounded amplification: at most 11 segments (the depth limit), each within the message.
            self.assertLessEqual(len(name), 12 * len(msg) + 2)
        cases("pair/read_name", 1, ITER, body)

    def test_qname_roundtrip(self):
        def body(i, r):
            labels = ["".join(r.choice("abcdefghijklmnopqrstuvwxyz0123456789-_ ") for _ in range(r.randrange(1, 30)))
                      for _ in range(r.randrange(1, 5))]
            name = ".".join(labels) + "."
            raw = P.qname(name)
            self.assertEqual(P.read_name(raw, 0), (name, len(raw)))
        cases("pair/qname", 2, ITER // 4, body)

    # -------------------------------------------------------------- parse

    def test_parse_valid_then_damaged(self):
        r0 = rng(3)
        ptrs, srvs, addrs, addrs6 = set(), {}, {}, {}
        P.parse(valid_response(r0), ptrs, srvs, addrs, addrs6)
        self.assertTrue(ptrs and srvs and addrs and addrs6, "the valid response must parse")
        self.assertTrue(P.resolved(ptrs, srvs, addrs, addrs6))

        def body(i, r):
            msg = valid_response(r)
            for _ in range(r.randrange(0, 4)):
                msg = damage(r, msg)
            ptrs, srvs, addrs, addrs6 = set(), {}, {}, {}
            try:
                with deadline():
                    P.parse(msg, ptrs, srvs, addrs, addrs6)
            except MDNS_OK:
                pass
            # Whatever was learnt, turning it into answers must not raise, and what reaches the
            # user is display text at a plausible address.
            with deadline():
                for addr, name in P.resolved(ptrs, srvs, addrs, addrs6):
                    self.assertIsInstance(P.plausible(addr), bool)
                    shown = P.display_name(name)
                    self.assertTrue(1 <= len(shown) <= 64 and all(" " <= c <= "~" for c in shown), repr(shown))
        cases("pair/parse", 4, ITER, body)

    def test_parse_random_bytes(self):
        def body(i, r):
            try:
                with deadline():
                    P.parse(rbytes(r, r.randrange(0, 200)), set(), {}, {}, {})
            except MDNS_OK:
                pass
        cases("pair/parse-noise", 5, ITER // 2, body)

    # -------------------------------------------------------------- discovery loop

    class FakeTime:
        """The discovery loop's clock, ticking 50 ms per call so a 'wait' costs no real time."""
        def __init__(self):
            self.t = 1000.0

        def time(self):
            self.t += 0.05
            return self.t

    class FakeMdnsSocket:
        def __init__(self, datagrams):
            self.q = list(datagrams)

        def sendto(self, *a):
            return 0

        def settimeout(self, t):
            pass

        def recvfrom(self, n):
            if not self.q:
                raise socket.timeout()
            return self.q.pop(0), ("192.168.1.9", 5353)

        def close(self):
            pass

    def _run_discovery(self, datagrams):
        real_time, real_sock = P.time, P.mdns_socket
        P.time = Fuzz.FakeTime()
        P.mdns_socket = lambda: Fuzz.FakeMdnsSocket(datagrams)
        try:
            with deadline(5):
                return P.via_mdns(3)
        finally:
            P.time, P.mdns_socket = real_time, real_sock

    def test_discovery_survives_hostile_datagrams_and_still_finds_the_phone(self):
        def good(r):
            ptr = rr(P.qname(P.SERVICE), 12, P.qname("Pixel." + P.SERVICE))
            srv = rr(P.qname("Pixel." + P.SERVICE), 33, struct.pack(">HHH", 0, 0, 7777) + P.qname("p.local."))
            return header(an=1, ar=2) + ptr + srv + rr(P.qname("p.local."), 1, bytes([192, 168, 1, 50]))

        def hostile_answer(r, addr_bytes):
            """A well-formed answer advertising an address no phone on this LAN can have."""
            ptr = rr(P.qname(P.SERVICE), 12, P.qname("Evil." + P.SERVICE))
            srv = rr(P.qname("Evil." + P.SERVICE), 33, struct.pack(">HHH", 0, 0, 7777) + P.qname("e.local."))
            return header(an=1, ar=2) + ptr + srv + rr(P.qname("e.local."), 1, addr_bytes)

        def body(i, r):
            # Every damaged datagram goes in: none may end discovery any more.
            noise = [damage(r, valid_response(r)) for _ in range(r.randrange(0, 6))]
            bait = [hostile_answer(r, bytes(a)) for a in ([8, 8, 8, 8], [127, 0, 0, 1], [100, 64, 0, 1], [169, 254, 1, 1], [0, 0, 0, 0])]
            stream = noise + r.sample(bait, r.randrange(0, 3))
            got = self._run_discovery(stream)
            # A damaged copy of a real announcement can still be a plausible phone; a bait address never is.
            for addr, name in got:
                self.assertTrue(P.plausible(addr), got)
                self.assertTrue(all(" " <= c <= "~" for c in P.display_name(name)))
            self.assertFalse([a for a, _ in got if a.split(":")[0] in ("8.8.8.8", "127.0.0.1", "100.64.0.1", "169.254.1.1", "0.0.0.0")], got)
            with_phone = self._run_discovery(stream + [good(r)])
            # With the junk in front, discovery still ends with plausible answers (records of damaged
            # datagrams stay in the tables and can resolve later, and the first plausible answer
            # ends the wait, so which one comes first is not fixed)...
            mixed = self._run_discovery(stream + [good(r)])
            self.assertTrue(mixed and all(P.plausible(a) for a, _ in mixed), mixed)
            # ...and bait aimed at the wait (well-formed, implausible) cannot hide the real phone.
            baited = self._run_discovery(r.sample(bait, r.randrange(0, 5)) + [good(r)])
            self.assertEqual([a for a, _ in baited], ["192.168.1.50:7777"], baited)
        cases("pair/discovery", 6, max(50, ITER // 40), body)

    def test_truncated_a_record_is_dropped_not_fatal(self):
        """One datagram on 5353 with an A record that claims 4 address bytes and ends early used to
        make socket.inet_ntoa raise OSError, which via_mdns does not catch: any host on the LAN
        could end `pair.py discover` with a traceback. parse() now checks the bytes that arrived,
        not the length the sender claimed. The phone answering after it must still be found."""
        name = P.qname("p.local.")
        bad = header(an=1) + name + struct.pack(">HHIH", 1, 1, 120, 4) + b"\x01\x02"
        ptr = rr(P.qname(P.SERVICE), 12, P.qname("Pixel." + P.SERVICE))
        srv = rr(P.qname("Pixel." + P.SERVICE), 33, struct.pack(">HHH", 0, 0, 7777) + P.qname("p.local."))
        good = header(an=1, ar=2) + ptr + srv + rr(P.qname("p.local."), 1, bytes([192, 168, 1, 50]))
        self.assertEqual([a for a, _ in self._run_discovery([bad, good])], ["192.168.1.50:7777"])

    def test_truncated_aaaa_record_is_dropped_not_fatal(self):
        """The same lie in an AAAA record (claims 16, carries 5) must not end discovery either."""
        bad = header(an=1) + P.qname("p.local.") + struct.pack(">HHIH", 28, 1, 120, 16) + b"\xfd\x00\x00\x00\x01"
        addrs6 = {}
        P.parse(bad, set(), {}, {}, addrs6)    # raises nothing
        self.assertEqual(addrs6, {})

    def test_cmd_discover_prints_only_plausible_addresses_with_display_names(self):
        def body(i, r):
            hostile_names = ["Pixel\n1) 10.0.0.66:7777", "\x1b[2J\x1b[Hroot", "a" * 5000, "\u202eevil", "\x00\x00", "\n\n", "x\ry"]
            found = [(r.choice(["192.168.1.2:7777", "8.8.8.8:7777", "[fd00::1]:7777", "127.0.0.1:7777", "junk", "1.2.3.4:65535", ":7777", "[::1", "1.2.3.4:0"]),
                      r.choice(hostile_names) + "".join(chr(r.randrange(0x20, 0x2FFF)) for _ in range(r.randrange(0, 5))))
                     for _ in range(r.randrange(0, 5))]
            real = (P.via_avahi, P.via_mdns)
            P.via_avahi, P.via_mdns = (lambda t: found), (lambda t, on_tick=None: [])
            out = io.StringIO()
            try:
                with contextlib.redirect_stdout(out), deadline():
                    P.cmd_discover(type("A", (), {"timeout": 1.0, "verbose": False, "qr_stdin": False})())
            except MDNS_OK:
                self.fail("cmd_discover let a malformed answer escape: %r" % (found,))
            finally:
                P.via_avahi, P.via_mdns = real
            for line in out.getvalue().splitlines():
                addr, name = line.split("\t")          # exactly two fields per line
                self.assertTrue(P.plausible(addr), line)
                self.assertTrue(all(" " <= c <= "~" for c in name) and len(name) <= 64, repr(line))
            self.assertEqual(out.getvalue().count("\n"), len(out.getvalue().splitlines()))
        cases("pair/cmd_discover", 7, max(100, ITER // 20), body)

    # -------------------------------------------------------------- the agent's frames

    class FakeSock:
        """A socket that hands out `chunk` bytes at most per recv, then EOF (or an error)."""
        def __init__(self, data, chunk, end="eof"):
            self.data, self.chunk, self.end, self.asked, self.taken, self.sent = data, chunk, end, 0, 0, b""

        def recv(self, n):
            self.asked = max(self.asked, n)
            if not self.data:
                if self.end == "reset":
                    raise ConnectionResetError()
                if self.end == "timeout":
                    raise socket.timeout()
                return b""
            out, self.data = self.data[:min(n, self.chunk)], self.data[min(n, self.chunk):]
            self.taken += len(out)
            return out

        def sendall(self, b):
            self.sent += b

        def getpeername(self):
            return ("192.168.1.50", 7777)

        def settimeout(self, t):
            pass

        def close(self):
            pass

    def agent(self, data, chunk=10 ** 9, end="eof"):
        a = P.Agent.__new__(P.Agent)
        a.sock = Fuzz.FakeSock(data, chunk, end)
        return a

    @staticmethod
    def answer(body):
        return struct.pack(">I", len(body)) + body

    def run_agent(self, op, data, chunk):
        a = self.agent(data, chunk, end=random.Random(len(data)).choice(["eof", "reset", "timeout"]))
        try:
            with deadline():
                res = op(a)
            return ("ok", res), a
        except AGENT_OK as e:
            return ("err", type(e).__name__), a

    def hostile_answer(self, r):
        k = r.randrange(7)
        if k == 0:
            return rbytes(r, r.randrange(0, 60))
        n = r.choice([0, 1, 4, 5, 6, 64, 4096, 4097, 65536, 65537, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF])
        if k == 1:
            return struct.pack(">I", n) + rbytes(r, r.randrange(0, 40))
        keys = [P_KEY, rbytes(r, r.randrange(0, 50))]
        if k == 2:                                                          # a real identities answer, lying about the count
            body = bytes([12]) + struct.pack(">I", r.choice([0, 1, 2, 3, 64, 65, 0xFFFFFFFF])) + b"".join(P.s(x) + P.s(b"c") for x in keys)
            return self.answer(body)
        if k == 3:                                                          # an answer of the wrong type
            return self.answer(bytes([r.randrange(256)]) + rbytes(r, r.randrange(0, 30)))
        if k == 4:                                                          # blobs inside the answer that lie
            body = bytes([12]) + struct.pack(">I", 1) + struct.pack(">I", r.choice([0, 3, 0xFFFFFFFF, 0x7FFFFFFF, 500])) + rbytes(r, r.randrange(0, 40))
            return self.answer(body)
        if k == 5:
            return flip(self.answer(bytes([12]) + struct.pack(">I", 1) + P.s(P_KEY) + P.s(b"comment")), r)
        return self.answer(bytes([6]) + b"".join(P.s(rbytes(r, r.randrange(0, 40))) for _ in range(r.randrange(0, 4))))

    def test_agent_frames_fail_closed_and_chunking_changes_nothing(self):
        def body(i, r):
            data = self.hostile_answer(r)
            for op, bound in ((lambda a: a.identities(), 65536), (lambda a: a.ext(b"x", b""), 4096)):
                whole, aw = self.run_agent(op, data, 10 ** 9)
                drip, ad = self.run_agent(op, data, 1)                     # one byte per recv
                self.assertEqual(whole, drip, "short reads must not change the outcome")
                self.assertLessEqual(aw.sock.asked, bound, "asked the socket for more than the cap")
                self.assertLessEqual(aw.sock.taken, 4 + bound)
                if whole[0] == "ok" and bound == 65536:                    # identities: a list of byte strings, at most 64
                    self.assertTrue(isinstance(whole[1], list) and len(whole[1]) <= 64 and all(isinstance(k, bytes) for k in whole[1]))
        cases("pair/agent-frames", 8, ITER // 2, body)

    def test_agent_valid_answers_parse(self):
        keys = [P_KEY, P_KEY[:-1] + b"\x00"]
        body = bytes([12]) + struct.pack(">I", 2) + b"".join(P.s(k) + P.s(b"sudostamp") for k in keys)
        for chunk in (1, 3, 10 ** 9):
            self.assertEqual(self.agent(self.answer(body), chunk).identities(), keys)
            self.assertEqual(self.agent(self.answer(bytes([6]) + P.s(b"abc")), chunk).ext(b"x", b""), P.s(b"abc"))
            self.assertIsNone(self.agent(self.answer(bytes([5])), chunk).ext(b"x", b""))

    def test_take_and_helpers_raise_only_valueerror(self):
        def body(i, r):
            b = rbytes(r, r.randrange(0, 60))
            if r.random() < 0.5:
                b = struct.pack(">I", r.choice([0, 1, 5, 0x7FFFFFFF, 0xFFFFFFFF, len(b)])) + b
            o = r.randrange(0, len(b) + 6)
            try:
                v, end = P.take(b, o)
                self.assertTrue(o + 4 <= end <= len(b) and len(v) == end - o - 4)
            except ValueError:
                pass
            self.assertIsInstance(P.valid_key(b), bool)
            ep = rbytes(r, 18)
            self.assertIsInstance(P.keepable(ep), bool)
            self.assertRegex(P.endpoint_text(ep), r"^(\[[0-9a-f:]+\]|[0-9.]+):[0-9]+$")
            txt = "".join(chr(r.choice([r.randrange(32, 127), r.randrange(0, 0x3000)])) for _ in range(r.randrange(0, 400)))
            shown = P.display_name(txt)
            self.assertTrue(1 <= len(shown) <= 64 and all(" " <= c <= "~" for c in shown), repr(shown))
            try:
                host, port = P.split_addr(txt)
            except ValueError:
                pass
        cases("pair/helpers", 9, ITER // 4, body)

    # -------------------------------------------------------------- cmd_pair against a phone that is not honest

    class Phone:
        """The phone as pair.py meets it: answers pair-commit, pair-reveal, pair-done. `fault`
        corrupts one thing; None is the honest phone."""
        def __init__(self, fault=None, rnd=None, v3=True):
            self.fault, self.r = fault, rnd or random.Random(0)
            self.v3 = v3            # False: an app before 2.0, which knows no pairing v3 message
            self.host = None        # the host key it received (v3)
            self.v4 = True          # False: an app that knows no pairing v4 message
            self.th = None          # the computer's tailnet addresses it received (v4)
            self.tp = P.tailnet_encode([ipaddress.ip_address("100.64.0.20"), ipaddress.ip_address("fd7a:115c:a1e0::20")])
            self.names = []         # every message it was sent
            self.np = bytes(range(100, 132))
            self.dialled = P.endpoint(("192.168.1.50", 7777))
            if fault == "relay":                       # it committed to where IT was reached: not where we dialled
                self.dialled = P.endpoint(("192.168.1.66", 7777))
            self.stable = self.dialled
            self.nh = None
            self.stage = 0
            self.done = False       # pair-done arrived; the person's yes lists the key
            self.attests = fault in ("taps-no", "slow-yes")   # answers attest-v1 (an app since 1.5)
            self.attest_asks = 0
            self.lists = 0          # identities answers so far ("slow-yes": the yes comes on the third)

        def commitment(self):
            return P.commitment(P_KEY, self.np, self.dialled, self.stable)

        # the Agent interface cmd_pair uses
        def __call__(self, addr, timeout=30):
            self.sock = Fuzz.FakeSock(b"", 1)
            return self

        def close(self):
            pass

        def committed(self):
            """What goes into c: c itself is right whatever Tp is, so a malformed one meets the parser."""
            return P.hashlib.sha256(P.framed(P.COMMIT_TAG_V4, P_KEY, self.np, self.dialled, self.stable, self.sent_tp())).digest()

        def sent_tp(self):
            return {"tp-range": P.s(bytes([192, 0, 2, 1])), "tp-trailing": self.tp + b"\0", "tp-order": self.tp[8:] + self.tp[:8],
                    "tp-two": self.tp[:8] * 2, "tp-none": b""}.get(self.fault, self.tp)

        def ext_v4(self, name, payload):
            f = self.fault
            if not self.v4 or f == "refuse-v4":
                return None
            if name == P.EXT_COMMIT_V4:
                return P.s(self.committed())
            self.nh, o = P.take(payload, 0)
            self.host, o = P.take(payload, o)
            self.th, o = P.take(payload, o)
            assert o == len(payload)
            if f == "mitm-th":          # someone between offers their own address as the computer's
                self.th = P.tailnet_encode([ipaddress.ip_address("100.64.0.66")])
            tp = P.tailnet_encode([ipaddress.ip_address("100.64.0.66")]) if f == "mitm-tp" else self.sent_tp()
            return P.s(P_KEY) + P.s(self.np) + P.s(self.dialled) + P.s(self.stable) + P.s(tp) + (b"\0" if f == "trailing-v4" else b"")

        def ext(self, name, payload, limit=4096):
            f = self.fault
            self.names.append(name)
            if name in (P.EXT_COMMIT_V4, P.EXT_REVEAL_V4):
                return self.ext_v4(name, payload)
            if name == getattr(P, "EXT_ATTEST", None):
                if not self.attests:
                    return None   # a phone without attest-v1: pairing must still go through, unattested
                self.attest_asks += 1
                # The phone serves the attestation while its pairing is open; after the person's
                # No it refuses (PairingSession.attestation). "taps-no": open for the first ask only.
                if f == "taps-no" and self.attest_asks > 1:
                    return None
                return P.s(P.attest_challenge(self.np, self.dialled, self.stable)) + P.s(b"not a real certificate")
            if name == P.EXT_COMMIT:
                if f == "refuse-commit":
                    return None
                c = self.commitment()
                if f == "bad-commitment":
                    c = flip(c, self.r)
                if f == "short-commit":
                    return P.s(c)[:-1]
                return P.s(c)
            if name == P.EXT_REVEAL_V3 and not self.v3:
                return None
            if name in (P.EXT_REVEAL, P.EXT_REVEAL_V3):
                self.nh, o = P.take(payload, 0)
                if name == P.EXT_REVEAL_V3:
                    self.host, _ = P.take(payload, o)
                    if f == "mitm-host":            # someone between swapped in their own host key
                        self.host = flip(self.host, self.r)
                if f == "refuse-reveal":
                    return None
                key, np_, d, st = P_KEY, self.np, self.dialled, self.stable
                if f == "flip-key":
                    key = flip(key, self.r)
                if f == "flip-np":
                    np_ = flip(np_, self.r)
                if f == "flip-dialled":
                    d = flip(d, self.r)
                if f == "flip-stable":
                    st = flip(st, self.r)
                if f == "short-nonce":
                    np_ = np_[:-1]
                if f == "truncated-reveal":
                    return (P.s(key) + P.s(np_) + P.s(d) + P.s(st))[:-3]
                return P.s(key) + P.s(np_) + P.s(d) + P.s(st)
            if name == P.EXT_DONE:
                if f == "refuse-done":
                    return None
                self.done = True
                return b""
            raise AssertionError(name)

        def identities(self):
            # The phone lists a newly paired key only after the person taps Yes.
            self.lists += 1
            if self.fault == "slow-yes" and self.lists < 3:
                return []
            return [P_KEY] if self.done and self.fault not in ("no-yes", "taps-no") else []

        def typed_code(self):
            if self.th is not None:
                return P.code_v4(P_KEY, self.np, self.nh, self.dialled, self.stable, self.host, self.th, self.sent_tp())
            return P.code(P_KEY, self.np, self.nh, self.dialled, self.stable, self.host)

    def pair_once(self, phone, typed=None, addr_out=None, qr_secret_file=None, host_key_pub=None,
                  tailnet=None, tailnet_out=None):
        real_agent, real_read = P.Agent, P.read_line
        P.Agent = phone
        P.read_line = lambda: typed if typed is not None else phone.typed_code()
        out, err = io.StringIO(), io.StringIO()
        # Every pair.py option at its default, as argparse would give it; attestation is not required.
        args = type("A", (), {"phone": "192.168.1.50:7777", "label": "host", "addr_out": addr_out,
                              "attest_out": None, "require_attestation": False, "check_revocation": False,
                              "json_fd": None, "fail_out": None, "qr_secret_file": qr_secret_file,
                              "host_key_pub": host_key_pub,
                              "tailnet": tailnet, "tailnet_out": tailnet_out})()
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), deadline(5):
                P.cmd_pair(args)
            code = None
        except SystemExit as e:
            code = e.code
        finally:
            P.Agent, P.read_line = real_agent, real_read
        return code, out.getvalue(), err.getvalue()

    def test_cmd_pair_pins_only_the_honest_phone(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "addr")
            code, out, err = self.pair_once(Fuzz.Phone(), addr_out=f)
            self.assertIsNone(code, err)
            self.assertEqual(out.count("\n"), 1)
            self.assertTrue(out.startswith("ecdsa-sha2-nistp256 "), out)
            with open(f) as fh:
                self.assertEqual(fh.read(), "192.168.1.50:7777\n")

        faults = ["refuse-commit", "bad-commitment", "short-commit", "refuse-reveal", "flip-key", "flip-np", "flip-dialled",
                  "flip-stable", "short-nonce", "relay", "truncated-reveal", "refuse-done"]
        for fault in faults:
            for n in range(8):
                code, out, err = self.pair_once(Fuzz.Phone(fault, random.Random(n)))
                self.assertEqual(out, "", "%s: a key line was printed (pinned): %r / %s" % (fault, out, err))
                self.assertIsNotNone(code, "%s: cmd_pair returned as if it succeeded" % fault)

        # A wrong, short, long or non-numeric code: nothing is pinned, and the person is told.
        for typed in ["", "000000", "12345", "1234567", "abcdef", " ", "1 2 3 4 5 6", "\x00" * 6]:
            ph = Fuzz.Phone()
            code, out, err = self.pair_once(ph, typed=typed)
            if "".join(c for c in typed if c.isdigit()) == ph.typed_code():
                continue                                                    # a spaced correct code is fine
            self.assertEqual(out, "", typed)
            self.assertEqual(code, 1, typed)

    def test_nothing_is_pinned_until_the_phone_lists_the_key(self):
        # pair-done is not proof (a party in the middle can send it): the phone asks the person and
        # lists the key only after their yes. Without it, this computer pins nothing.
        saved = P.CONFIRM_S
        P.CONFIRM_S = 1
        try:
            code, out, err = self.pair_once(Fuzz.Phone("no-yes"))
        finally:
            P.CONFIRM_S = saved
        self.assertEqual(out, "", err)
        self.assertIsNotNone(code)
        self.assertIn("NOT pinned", str(code) + err)

    def test_no_on_the_phone_stops_the_wait(self):
        # The person taps No: the phone stops serving this pairing's attestation, and pair.py stops
        # waiting at once instead of after CONFIRM_S. Nothing is pinned.
        assert P.CONFIRM_S >= 60
        t = time.monotonic()
        code, out, err = self.pair_once(Fuzz.Phone("taps-no"))
        self.assertLess(time.monotonic() - t, 4, "pair.py waited for the yes after the phone's No")
        self.assertEqual(out, "", err)
        self.assertIn("NOT pinned", str(code) + err)
        # While the pairing is open the attestation keeps coming: the wait goes on until the yes.
        ph = Fuzz.Phone("slow-yes")
        code, out, err = self.pair_once(ph)
        self.assertIsNone(code, err)
        self.assertTrue(out.startswith("ecdsa-sha2-nistp256 "), out)
        self.assertGreaterEqual(ph.attest_asks, 2)

    def test_pairing_v3_carries_the_host_key_and_the_code_covers_it(self):
        code, out, err = self.pair_once(Fuzz.Phone(), host_key_pub=HOST_PUB.hex())
        self.assertIsNone(code, err)
        self.assertTrue(out.startswith("ecdsa-sha2-nistp256 "), out)
        # Someone in between replaces the host key: the phone shows the code for THEIR key, which
        # is not the code this computer expects. Nothing is pinned.
        for n in range(8):
            ph = Fuzz.Phone("mitm-host", random.Random(n))
            code, out, err = self.pair_once(ph, host_key_pub=HOST_PUB.hex())
            self.assertEqual(out, "", "pinned with a substituted host key")
            self.assertEqual(code, 1)
        # A phone before 2.0: v2, for sudo, and the person is told secrets need an update.
        ph = Fuzz.Phone(v3=False)
        code, out, err = self.pair_once(ph, host_key_pub=HOST_PUB.hex())
        self.assertIsNone(code, err)
        self.assertIsNone(ph.host)
        self.assertIn("older than 2.0", err)
        # A malformed --host-key-pub stops before the phone is dialled.
        for bad in ["", "04", "05" + HOST_PUB.hex()[2:], HOST_PUB.hex() + "00", "zz" * 65]:
            code, out, err = self.pair_once(Fuzz.Phone(), host_key_pub=bad or "x")
            self.assertEqual(out, "")
            self.assertIsNotNone(code)

    TH = bytes.fromhex("000000046440000a00000010fd7a115ca1e000000000000000000010")

    def test_pairing_v4_carries_both_address_sets_and_writes_the_phones(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "tailnet")
            for host, fault, want in ((HOST_PUB.hex(), None, "100.64.0.20:7777\n[fd7a:115c:a1e0::20]:7777\n"),
                                      (None, None, "100.64.0.20:7777\n[fd7a:115c:a1e0::20]:7777\n"), (None, "tp-none", "")):
                ph = Fuzz.Phone(fault)
                code, out, err = self.pair_once(ph, host_key_pub=host, tailnet=self.TH, tailnet_out=f)
                self.assertIsNone(code, err)
                self.assertTrue(out.startswith("ecdsa-sha2-nistp256 "), out)
                self.assertEqual((ph.th, ph.host), (self.TH, HOST_PUB if host else b""))
                with open(f) as fh:
                    self.assertEqual(fh.read(), want)
                os.unlink(f)
            for fault in ("mitm-th", "mitm-tp", "tp-range", "tp-trailing", "tp-order", "tp-two", "trailing-v4", "refuse-v4"):
                ph = Fuzz.Phone(fault)
                code, out, err = self.pair_once(ph, host_key_pub=HOST_PUB.hex(), tailnet=self.TH, tailnet_out=f)
                self.assertEqual(out, "", fault)
                self.assertIsNotNone(code, fault)
                self.assertFalse(os.path.exists(f), fault)

    def test_a_phone_on_no_tailnet_is_paired_and_the_person_is_told(self):
        # Such a phone does not ask about the addresses (PairingSession.offered): naming its switch
        # would send the person looking for something that is not there.
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            for qr, make in ((None, Fuzz.Phone), (self.qr_file(d), Fuzz.QrPhone)):
                for tp in (b"", None):
                    ph = make()
                    if tp is not None:
                        ph.tp = tp
                    code, out, err = self.pair_once(ph, typed="" if qr else None, host_key_pub=HOST_PUB.hex(), tailnet=self.TH, qr_secret_file=qr)
                    self.assertIsNone(code, err)
                    self.assertTrue(out.startswith("ecdsa-sha2-nistp256 "), out)
                    self.assertEqual("no Tailscale address right now" in err, tp == b"", err)
                    self.assertEqual("accept this computer over Tailscale" in err, tp is None, err)

    def test_v4_never_falls_back_to_an_older_pairing(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            for ph, q in ((Fuzz.Phone(), None), (Fuzz.QrPhone(), self.qr_file(d))):
                ph.v4 = False
                code, out, err = self.pair_once(ph, typed="", host_key_pub=HOST_PUB.hex(), tailnet=self.TH, qr_secret_file=q)
                self.assertEqual(out, "")
                self.assertIn("NOTHING was pinned", str(code))
                self.assertFalse({P.EXT_COMMIT, P.EXT_REVEAL, P.EXT_REVEAL_V3, P.EXT_QR_COMMIT, P.EXT_QR_COMMIT_V2} & set(ph.names), ph.names)

    def test_qr_pairing_v4(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            q, f = self.qr_file(d), os.path.join(d, "tailnet")
            ph = Fuzz.QrPhone()
            code, out, err = self.pair_once(ph, typed="", qr_secret_file=q, host_key_pub=HOST_PUB.hex(), tailnet=self.TH, tailnet_out=f)
            self.assertIsNone(code, err)
            self.assertTrue(out.startswith("ecdsa-sha2-nistp256 "), out)
            self.assertEqual((ph.th, ph.host), (self.TH, HOST_PUB))
            with open(f) as fh:
                self.assertEqual(fh.read(), "100.64.0.20:7777\n[fd7a:115c:a1e0::20]:7777\n")
            os.unlink(f)
            for fault in ("mitm-th", "mitm-tp", "tp-range", "tp-trailing", "tp-order", "tp-two", "trailing-v4", "refuse-v4"):
                code, out, err = self.pair_once(Fuzz.QrPhone(fault), typed="", qr_secret_file=q, tailnet=self.TH, tailnet_out=f)
                self.assertEqual(out, "", fault)
                self.assertIsNotNone(code, fault)
                self.assertFalse(os.path.exists(f), fault)
            # The phone asks the person about the addresses; until they finish there, nothing is pinned.
            saved, P.CONFIRM_S = P.CONFIRM_S, 1
            try:
                code, out, err = self.pair_once(Fuzz.QrPhone("no-yes"), typed="", qr_secret_file=q, tailnet=self.TH, tailnet_out=f)
            finally:
                P.CONFIRM_S = saved
            self.assertEqual(out, "", err)
            self.assertIn("NOT pinned", str(code))
            self.assertFalse(os.path.exists(f))

    def test_cmd_pair_random_phone_answers_never_pin(self):
        class Noise(Fuzz.Phone):
            def ext(self, name, payload, limit=4096):
                r = self.r
                k = r.randrange(5)
                if k == 0:
                    return None
                if k == 1:
                    return rbytes(r, r.randrange(0, 200))
                if k == 2:
                    return b"".join(P.s(rbytes(r, r.choice([0, 32, 18, 104, 65]))) for _ in range(r.randrange(0, 5)))
                if k == 3:
                    return P.s(P_KEY) + P.s(rbytes(r, 32)) + P.s(P.endpoint(("192.168.1.50", 7777))) * 2
                return struct.pack(">I", r.choice([0xFFFFFFFF, 0x7FFFFFFF])) + rbytes(r, 10)

        def body(i, r):
            ph = Noise(rnd=r)
            ph.nh = rbytes(r, 32)
            code, out, err = self.pair_once(ph, typed="%06d" % r.randrange(10 ** 6), tailnet=self.TH if i % 2 else None)
            self.assertEqual(out, "", "pinned a key on garbage: %r" % out)
            self.assertIsNotNone(code)
        cases("pair/cmd_pair-noise", 10, max(200, ITER // 20), body)

    # -------------------------------------------------------------- cmd_pair by QR code (qr-v1)

    QR = bytes(range(100, 116))

    class QrPhone(Phone):
        """The phone that scanned the code, as pair.py meets it: answers pair-qr and
        pair-qr-done. It checks the computer's proof like the app does; `fault` corrupts one
        thing of its own answer."""
        def ext(self, name, payload, limit=4096):
            f, s = self.fault, Fuzz.QR
            self.names.append(name)
            if name == getattr(P, "EXT_ATTEST", None):
                return None
            if name == P.EXT_QR_HELLO:
                tag, o = P.take(payload, 0)
                nq, _ = P.take(payload, o)
                if f == "refuse-hello" or tag != P.qr_hello(s):
                    return None
                self.nc = bytes(range(200, 232))
                m = P.qr_hello_reply_mac(s, nq, self.nc)
                if f == "liar-hello":            # says SUCCESS without knowing the secret
                    m = bytes(32)
                return P.s(self.nc) + P.s(m)
            if name == P.EXT_QR_COMMIT_V4:
                if not self.v4 or f == "refuse-v4":
                    return None
                nh, o = P.take(payload, 0)
                self.host, o = P.take(payload, o)
                self.th, o = P.take(payload, o)
                mac, o = P.take(payload, o)
                th = P.tailnet_encode([ipaddress.ip_address("100.64.0.66")]) if f == "mitm-th" else self.th
                nc, self.nc = self.nc, None
                if o != len(payload) or not P.hmac.compare_digest(mac, P.qr_commit_mac_v4(s, nh, nc, self.dialled, self.host, th)):
                    return None
                self.nh = nh
                m = P.qr_phone_mac_v4(s, nh, nc, P_KEY, self.np, self.dialled, self.stable, self.sent_tp())
                tp = P.tailnet_encode([ipaddress.ip_address("100.64.0.66")]) if f == "mitm-tp" else self.sent_tp()
                return b"".join(P.s(x) for x in (P_KEY, self.np, self.dialled, self.stable, tp, m)) + (b"\0" if f == "trailing-v4" else b"")
            if name == P.EXT_QR_COMMIT_V2 and not self.v3:
                return None
            if name in (P.EXT_QR_COMMIT, P.EXT_QR_COMMIT_V2):
                nh, o = P.take(payload, 0)
                host = None
                if name == P.EXT_QR_COMMIT_V2:
                    host, o = P.take(payload, o)
                    if f == "mitm-host":
                        host = flip(host, self.r)
                mac, _ = P.take(payload, o)
                # Any commit spends this connection's hello nonce, refused or not (as the app's
                # helloNonces.remove does): a second commit on the connection has none.
                nc, self.nc = getattr(self, "nc", None), None
                # Where the phone was really dialled: a relay's computer proved the secret over
                # the relay's address, so the honest phone refuses (as the app does).
                where = P.endpoint(("192.168.1.66", 7777)) if f == "relay" else self.dialled
                if f == "refuse-commit" or nc is None or not P.hmac.compare_digest(mac, P.qr_commit_mac(s, nh, nc, where, host)):
                    return None
                self.nc = nc        # the phone's own MAC below is over it
                self.host = host
                self.nh = nh
                key, np_, d, st = P_KEY, self.np, self.dialled, self.stable
                m = P.qr_phone_mac(s, nh, self.nc, key, np_, d, st)
                if f == "flip-mac":
                    m = flip(m, self.r)
                if f == "flip-key":
                    key = flip(key, self.r)
                if f == "flip-np":
                    np_ = flip(np_, self.r)
                if f == "flip-dialled":
                    d = flip(d, self.r)
                if f == "flip-stable":
                    st = flip(st, self.r)
                if f == "wrong-secret":
                    m = P.qr_phone_mac(bytes(16), nh, self.nc, key, np_, d, st)
                if f == "liar-dialled":       # claims the address we dialled, with a valid proof: still must match
                    d = P.endpoint(("192.168.1.66", 7777))
                    m = P.qr_phone_mac(s, nh, self.nc, key, np_, d, st)
                body = P.s(key) + P.s(np_) + P.s(d) + P.s(st) + P.s(m)
                return body[:-3] if f == "truncated" else body
            if name == P.EXT_QR_DONE:
                nh, o = P.take(payload, 0)
                mac, _ = P.take(payload, o)
                if f == "refuse-done" or nh != self.nh or not P.hmac.compare_digest(mac, P.qr_done_mac(Fuzz.QR, nh, P_KEY)):
                    return None
                self.done = True
                return b""
            raise AssertionError(name)

    def qr_file(self, d):
        path = os.path.join(d, "qr")
        with open(path, "w") as fh:
            fh.write(base64.urlsafe_b64encode(Fuzz.QR).decode().rstrip("=") + "\n")
        return path

    def test_cmd_pair_by_qr_pins_only_the_phone_that_proves_the_secret(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            q = self.qr_file(d)
            code, out, err = self.pair_once(Fuzz.QrPhone(), typed="", qr_secret_file=q)
            self.assertIsNone(code, err)
            self.assertTrue(out.startswith("ecdsa-sha2-nistp256 ") and out.count("\n") == 1, out)
            for fault in ["refuse-hello", "liar-hello", "refuse-commit", "relay", "flip-mac", "flip-key", "flip-np", "flip-dialled", "flip-stable",
                          "wrong-secret", "liar-dialled", "truncated", "refuse-done"]:
                for n in range(8):
                    code, out, err = self.pair_once(Fuzz.QrPhone(fault, random.Random(n)), typed="", qr_secret_file=q)
                    self.assertEqual(out, "", "%s: a key line was printed (pinned): %r / %s" % (fault, out, err))
                    self.assertIsNotNone(code, "%s: cmd_pair returned as if it succeeded" % fault)
            # A malformed secret file: refused before the phone is even dialled.
            for bad in ["", "short", "A" * 23, base64.urlsafe_b64encode(Fuzz.QR).decode()]:
                p = os.path.join(d, "bad")
                with open(p, "w") as fh:
                    fh.write(bad + "\n")
                code, out, err = self.pair_once(Fuzz.QrPhone(), typed="", qr_secret_file=p)
                self.assertEqual(out, "", bad)
                self.assertIsNotNone(code, bad)

    def test_qr_pairing_v3_carries_the_host_key(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            q = self.qr_file(d)
            ph = Fuzz.QrPhone()
            code, out, err = self.pair_once(ph, typed="", qr_secret_file=q, host_key_pub=HOST_PUB.hex())
            self.assertIsNone(code, err)
            self.assertEqual(ph.host, HOST_PUB)
            for n in range(8):              # a swapped host key does not carry the computer's MAC
                code, out, err = self.pair_once(Fuzz.QrPhone("mitm-host", random.Random(n)), typed="", qr_secret_file=q,
                                                host_key_pub=HOST_PUB.hex())
                self.assertEqual(out, "")
                self.assertIsNotNone(code)
            ph = Fuzz.QrPhone(v3=False)
            code, out, err = self.pair_once(ph, typed="", qr_secret_file=q, host_key_pub=HOST_PUB.hex())
            self.assertIsNone(code, err)
            self.assertIsNone(ph.host)
            self.assertIn("older than 2.0", err)

    def test_cmd_pair_by_qr_random_answers_never_pin(self):
        import tempfile

        class Noise(Fuzz.QrPhone):
            def ext(self, name, payload, limit=4096):
                r = self.r
                k = r.randrange(4)
                if k == 0:
                    return None
                if k == 1:
                    return rbytes(r, r.randrange(0, 300))
                if k == 2:
                    return b"".join(P.s(rbytes(r, r.choice([0, 32, 18, 104, 65]))) for _ in range(r.randrange(0, 6)))
                return P.s(P_KEY) + P.s(rbytes(r, 32)) + P.s(P.endpoint(("192.168.1.50", 7777))) * 2 + P.s(rbytes(r, 32))

        with tempfile.TemporaryDirectory() as d:
            q = self.qr_file(d)

            def body(i, r):
                code, out, err = self.pair_once(Noise(rnd=r), typed="", qr_secret_file=q, tailnet=self.TH if i % 2 else None)
                self.assertEqual(out, "", "pinned a key on garbage: %r" % out)
                self.assertIsNotNone(code)
            cases("pair/cmd_pair-qr-noise", 11, max(200, ITER // 20), body)

    # -------------------------------------------------------------- install.sh --phone

    def need_phone_codes(self, values):
        """need_phone's exit status for each value: the function is cut out of install.sh and run in
        a subshell (no root, no side effect), exactly as the installer calls it."""
        with open(INSTALL) as f:
            src = f.read()
        m = re.search(r"^need_phone\(\) \{\n.*?^\}\n", src, re.S | re.M)
        self.assertIsNotNone(m, "need_phone() not found in install.sh")
        # With the helpers it calls: the check itself lives in phone_valid (doctor uses it too).
        helpers = "".join(h.group(0) for h in re.finditer(r"^phone_valid\(\) \{\n.*?^\}\n", src, re.S | re.M))
        script = helpers + m.group(0) + (
            'while IFS= read -r -d "" v; do PHONE_ADDR=$v; ( need_phone ) >/dev/null 2>&1; echo "$?"; done\n')
        data = b"".join(v.encode("utf-8", "surrogateescape") + b"\0" for v in values)
        p = subprocess.run(["bash", "-c", script], input=data, capture_output=True, timeout=600,
                           env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C"})
        self.assertEqual(p.returncode, 0, p.stderr)
        codes = [int(x) for x in p.stdout.split()]
        self.assertEqual(len(codes), len(values))
        return codes

    @staticmethod
    def oracle_phone(v):
        """Independent statement of what --phone may be: IPv4:port or [IPv6]:port, canonical port."""
        host, sep, port = v.rpartition(":")
        if not sep or not re.fullmatch(r"[1-9][0-9]{0,4}", port) or int(port) > 65535:
            return False
        if re.fullmatch(r"(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])", host):
            return True
        m = re.fullmatch(r"\[([0-9A-Fa-f:.]+)\]", host)
        if not m:
            return False
        try:
            ipaddress.IPv6Address(m.group(1))
            return True
        except ValueError:
            return False

    def test_phone_argument_accepts_only_address_and_port(self):
        good = ["192.168.1.50:7777", "10.0.0.1:1", "255.255.255.255:65535", "[fd00::1]:7777", "[::1]:7777",
                "[FD6C:5C93:23:1F7E:445B:9BFF:FE36:628A]:7777", "[::ffff:192.168.1.2]:7777", "0.0.0.0:80"]
        bad = ["", ":", ":7777", "192.168.1.50", "192.168.1.50:", "192.168.1.50:0", "192.168.1.50:65536", "192.168.1.50:07777",
               "192.168.1.50:+7777", "192.168.1.50:-1", "192.168.1.50:7777 ", " 192.168.1.50:7777", "192.168.1.50:7777\n",
               "192.168.1.50:7777\nauth sufficient pam_permit.so", "192.168.1.50:7777;id", "192.168.1.50:77 77",
               "phone.local:7777", "localhost:7777", "[192.168.1.50]:7777", "[fd00::1]", "[fd00::1:7777", "fd00::1:7777",
               "[fd00::1%eth0]:7777", "[fe80::1%1]:7777", "256.1.1.1:7777", "01.2.3.4:7777", "1.2.3:7777", "1.2.3.4.5:7777",
               "192.168.1.50:7777:7777", "192.168.1.50:77777", "192.168.1.50:\uff17\uff17\uff17\uff17", "\u0661.2.3.4:7777",
               "$(id):7777", "`id`:7777", "1.2.3.4:7777#", "1.2.3.4:7777\\", "[::1]:7777]", "[[::1]]:7777", "*:7777", "?.?.?.?:7777"]
        values = good + bad
        codes = self.need_phone_codes(values)
        for v, c in zip(values, codes):
            self.assertEqual(c, 0 if v in good else 2, repr(v))

    def test_phone_argument_fuzz_agrees_with_the_oracle_and_never_lets_text_through(self):
        n = max(200, ITER // 100)
        r = rng(11)
        alphabet = "0123456789abcdefABCDEF.:[]  \n\t;#%/-+xzg\\\"'$`"

        def one():
            k = r.randrange(5)
            if k == 0:
                return "".join(r.choice(alphabet) for _ in range(r.randrange(0, 30)))
            if k == 1:
                return "%d.%d.%d.%d:%d" % (r.randrange(300), r.randrange(300), r.randrange(300), r.randrange(300), r.randrange(70000))
            if k == 2:
                return "[%s]:%d" % (":".join("%x" % r.randrange(0x10000) for _ in range(r.randrange(1, 9))), r.randrange(70000))
            base = r.choice(["192.168.1.50:7777", "[fd00::1]:7777", "10.1.2.3:65535"])
            i = r.randrange(len(base) + 1)
            return base[:i] + r.choice(["", "\n", " ", ";", "\x00".replace("\x00", "0"), ":", "[", "]", "%", "\t", "a", "\r"]) + base[i + r.randrange(0, 2):]
        values = [one() for _ in range(n)]
        t0 = time.time()
        codes = self.need_phone_codes(values)
        accepted = 0
        for v, c in zip(values, codes):
            self.assertIn(c, (0, 2), repr(v))
            self.assertEqual(c == 0, self.oracle_phone(v), "need_phone disagrees with the oracle on %r" % v)
            if c == 0:
                accepted += 1
                # Whatever is accepted is safe to write into a PAM line: one line, no spaces, no quoting.
                self.assertRegex(v, r"^[0-9A-Fa-f.:\[\]]+$")
        print("fuzz install.sh need_phone: %d cases (%d accepted), seed %d, %.1fs" % (n, accepted, SEED, time.time() - t0), file=sys.stderr)


# The key blob every honest pairing uses: what the app makes (ecdsa-sha2-nistp256, uncompressed point).
P_KEY = P.s(b"ecdsa-sha2-nistp256") + P.s(b"nistp256") + P.s(b"\x04" + bytes(range(1, 65)))
# A computer's host key for pairing v3 (the test key of SecretProtocolTest.kt / test_secret.py).
HOST_PUB = bytes.fromhex("04b80a6328f448a8796d12339d9c16f4f7c057ba2c7684b396f55b7b95ae6d933c"
                         "4e308f4b1237f4d7d3798f8c1a834debefacfb70c020e5b2c970916b667e85a8")

if __name__ == "__main__":
    unittest.main(verbosity=1)
