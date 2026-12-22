#!/usr/bin/env python3
"""The probe's phone check (tools/sudostamp-probe.sh, phone_check) reads the pinned-key file the
way pam_rssh does: comment and blank lines are skipped, not fatal. A check that died on a comment
skipped the phone for every sudo, silently (exit 1 = "phone not there").

Runs the probe's own Python, cut from the script, against a fake phone on a real socket.
    python3 -I -B tools/test/test_probe_keys.py
"""
import base64
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
PROBE = os.path.join(HERE, "..", "sudostamp-probe.sh")
BLOB = b"\x00\x00\x00\x13ecdsa-sha2-nistp256" + b"\x00" * 8 + b"\x04" + b"k" * 64


def phone_check_source():
    text = open(PROBE).read()
    m = re.search(r"^phone_check\(\) \{\npython3 -I - .*?<<'PY'\n(.*?)^PY$", text, re.S | re.M)
    assert m, "phone_check's Python not found in the probe"
    return m.group(1)


class FakePhone(threading.Thread):
    """Answers one REQUEST_IDENTITIES with [blob]."""

    def __init__(self, blob):
        super().__init__(daemon=True)
        self.blob = blob
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(1)
        self.srv.settimeout(5)
        self.port = self.srv.getsockname()[1]

    def run(self):
        try:
            c, _ = self.srv.accept()
        except OSError:
            return
        with c:
            c.recv(5)
            comment = b"phone"
            body = bytes([12]) + struct.pack(">I", 1) + struct.pack(">I", len(self.blob)) + self.blob \
                + struct.pack(">I", len(comment)) + comment
            c.sendall(struct.pack(">I", len(body)) + body)
        self.srv.close()


class ProbeKeyFile(unittest.TestCase):
    def check(self, keyfile_text):
        phone = FakePhone(BLOB)
        phone.start()
        with tempfile.TemporaryDirectory() as d:
            keys = os.path.join(d, "user.keys")
            with open(keys, "w") as f:
                f.write(keyfile_text)
            r = subprocess.run([sys.executable, "-I", "-", "127.0.0.1:%d" % phone.port, keys, ""],
                               input=phone_check_source().encode(), capture_output=True, timeout=10)
        phone.join(5)
        return r.returncode

    def line(self):
        return "ecdsa-sha2-nistp256 %s phone\n" % base64.b64encode(BLOB).decode()

    def test_the_pinned_key_is_found(self):
        self.assertEqual(0, self.check(self.line()))

    def test_a_comment_line_before_the_key_does_not_hide_it(self):
        self.assertEqual(0, self.check("# SudoStamp: pinned by setup, see sudostamp doctor\n\n" + self.line()))

    def test_a_damaged_line_before_the_key_does_not_hide_it(self):
        self.assertEqual(0, self.check("ecdsa-sha2-nistp256 not*base64 x\n" + self.line()))

    def test_a_commented_out_key_is_not_pinned(self):
        # pam_rssh would not accept it, so the probe must not send sudo to the phone for it.
        self.assertEqual(2, self.check("#" + self.line()))

    def test_a_phone_offering_another_key_is_not_the_phone(self):
        # Control: the check can say no (2), so the green cases above mean something.
        other = BLOB[:-1] + b"j"
        self.assertEqual(2, self.check("ecdsa-sha2-nistp256 %s x\n" % base64.b64encode(other).decode()))


class Budget(unittest.TestCase):
    """budget=<seconds>, the whole script: two addresses share the 4 s one dead phone may cost."""

    def probe(self, *extra, blob=None):
        """(exit status, seconds, was it dialled) of `sudostamp-probe check` against a phone that never
        answers, or one that lists [blob]."""
        phone = FakePhone(blob) if blob else None
        srv = phone.srv if phone else socket.socket()
        if phone:
            phone.start()
        else:
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "user.keys"), "w") as f:
                f.write("ecdsa-sha2-nistp256 %s phone\n" % base64.b64encode(BLOB).decode())
            port = phone.port if phone else srv.getsockname()[1]
            t = time.monotonic()
            r = subprocess.run(["sh", PROBE, "check", "phone=127.0.0.1:%d" % port, "keys=" + d] + list(extra),
                               env=dict(os.environ, PAM_USER="user"), capture_output=True, timeout=20)
            t = time.monotonic() - t
        if phone:
            return r.returncode, t, True
        srv.settimeout(0.2)
        try:
            srv.accept()[0].close()
            dialled = True
        except OSError:
            dialled = False
        srv.close()
        return r.returncode, t, dialled

    def test_a_silent_phone_costs_its_budget_and_no_more(self):
        rc, t, dialled = self.probe("budget=0.5")
        self.assertEqual((1, True), (rc, dialled))
        self.assertGreater(t, 0.5)
        self.assertLess(t, 2)                    # python's start-up on a loaded runner; far from 4

    def test_the_default_is_still_four_seconds(self):
        rc, t, _ = self.probe()
        self.assertEqual(1, rc)
        self.assertGreater(t, 4)
        self.assertLess(t, 6)

    def test_a_phone_that_answers_passes_whatever_the_budget(self):
        self.assertEqual(0, self.probe("budget=1.5", blob=BLOB)[0])

    def test_a_budget_that_is_not_one_skips_the_phone_without_dialling(self):
        for bad in ("budget=", "budget=0", "budget=0.0", "budget=4.1", "budget=99", "budget=-1", "budget=nan",
                    "budget=1e0", "budget=1.5.1", "budget=.", "budget=1 ", "1.5", "bogus=1"):
            rc, _, dialled = self.probe(bad)
            self.assertEqual((1, False), (rc, dialled), bad)


if __name__ == "__main__":
    unittest.main()
