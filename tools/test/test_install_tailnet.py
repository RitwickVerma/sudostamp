#!/usr/bin/env python3
"""tools/install.sh with a second, tailnet address: the PAM block it writes, what it accepts, and how
its readers (apply, doctor) take the block apart again.

install.sh is loaded as a library: everything before its argument handling, with the functions that
look at the machine replaced. Nothing here installs, applies or needs root; the same block against a
real libpam and sudo is tools/test/e2e.sh, step 12k.
    python3 -I -B tools/test/test_install_tailnet.py
"""
import json
import os
import shlex
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
INSTALL = os.path.join(HERE, "..", "install.sh")
CUT = "# Arguments. Preferred over the environment"
LAN, TAILNET, TAILNET6 = "192.0.2.20:7777", "100.64.0.10:7777", "[fd7a:115c:a1e0::10]:7777"

# What install.sh of 2.1.0 (6b6471a) wrote, captured by running its block(): an update must not change
# the PAM file of anybody who did not ask for a tailnet address.
BEGIN = "# >>> SudoStamp >>> managed by tools/install.sh; 'install.sh rollback' removes it\n"
END = "# <<< SudoStamp <<<\n"
READER = ("auth       [success=ignore ignore=ignore default=1]  pam_exec.so quiet /usr/local/sbin/sudostamp-is-local\n"
          "auth       sufficient   pam_fprintd.so timeout=15 max-tries=1\n")
PROBE = ("auth       [success=ignore ignore=ignore default=1]  pam_exec.so quiet /usr/local/sbin/sudostamp-probe "
         "phone=%s keys=/etc/authorized_keys\n")
RSSH = ("auth       sufficient   pam_rssh.so ssh_agent_addr=%s auth_key_file=/etc/authorized_keys/${user}.keys "
        "cue cue_prompt=SudoStamp-approve-on-your-phone-(up-to-60s)\n")
AFTER = ("auth       [success=ignore ignore=ignore default=ignore]  pam_exec.so quiet /usr/local/sbin/sudostamp-probe "
         "after phone=%s keys=/etc/authorized_keys\n")


def bash(script, **env):
    """Run [script] with install.sh's functions defined."""
    with open(INSTALL) as f:
        src = f.read()
    assert src.count("\n" + CUT) == 1, "install.sh's argument handling not found"
    lib = src[:src.index("\n" + CUT)].replace('HERE="$(cd "$(dirname "$0")" && pwd)"',
                                              "HERE=" + shlex.quote(os.path.dirname(INSTALL)))
    assert "HERE=" + shlex.quote(os.path.dirname(INSTALL)) in lib
    stubs = """
module_ref() { echo pam_rssh.so; }
has_fprintd() { [ "${READER:-0}" = 1 ]; }
linux_pam() { [ "${PAMKIND:-linux}" = linux ]; }
"""
    base = {"PATH": os.environ["PATH"], "SUDOSTAMP_USER": "nobody"}
    return subprocess.run(["bash", "-c", lib + stubs + script, "install.sh"], env=dict(base, **env),
                          capture_output=True, text=True, timeout=60)


def block(lan, tailnet="", **env):
    r = bash("PHONE_ADDR=%s; TAILNET_ADDR=%s; block" % (shlex.quote(lan), shlex.quote(tailnet)), **env)
    assert r.returncode == 0 and not r.stderr, r.stderr
    return r.stdout


class Block(unittest.TestCase):
    def test_without_a_tailnet_address_it_is_2_1_0s_byte_for_byte(self):
        for lan in (LAN, "[fd00::5]:7777"):
            self.assertEqual(block(lan), BEGIN + PROBE % lan + RSSH % lan + AFTER % lan + END)
            self.assertEqual(block(lan, READER="1"), BEGIN + READER + PROBE % lan + RSSH % lan + AFTER % lan + END)
            self.assertEqual(block(lan, PAMKIND="openpam"), BEGIN + RSSH % lan + END)

    def test_with_one_lan_comes_first_and_its_failure_jumps_the_tailnet(self):
        for t in (TAILNET, TAILNET6):
            lan_probe = (PROBE % LAN).replace("phone=", "first phone=").replace("\n", " budget=1.5\n")
            lan_rssh = (RSSH % LAN).replace("sufficient", "[success=done new_authtok_reqd=done default=2]")
            tail_probe = (PROBE % t).replace("\n", " budget=2.5\n")
            want = lan_probe + lan_rssh + tail_probe + RSSH % t + AFTER % LAN + END
            self.assertEqual(block(LAN, t), BEGIN + want)
            self.assertEqual(block(LAN, t, READER="1"), BEGIN + READER + want)

    def test_the_jump_lands_on_the_hook_and_the_budgets_add_up_to_four(self):
        lines = block(LAN, TAILNET).splitlines()
        i = next(n for n, l in enumerate(lines) if "default=2]" in l)
        self.assertIn(" after phone=", lines[i + 3])
        self.assertEqual(4.0, sum(float(l.rsplit("budget=", 1)[1]) for l in lines if "budget=" in l))


class Option(unittest.TestCase):
    def need(self, addr, given=1, **env):
        r = bash("TAILNET_GIVEN=%d; TAILNET_ADDR=%s; need_tailnet_phone; echo accepted" % (given, shlex.quote(addr)), **env)
        return r.returncode, r.stdout.strip(), r.stderr

    def test_tailnet_addresses_are_accepted(self):
        for a in (TAILNET, TAILNET6, "100.64.0.0:1", "100.127.255.255:65535", "[fd7a:115c:a1e0:ffff::1]:7777"):
            self.assertEqual((0, "accepted", ""), self.need(a), a)

    def test_anything_else_exits_2(self):
        for a in ("", LAN, "100.63.255.255:7777", "100.128.0.0:7777", "[fd7a:115c:a1e1::1]:7777", "[fd00::1]:7777",
                  "[::ffff:100.64.0.10]:7777", "100.64.0.10", "100.64.0.10:0", "100.64.0.10:07777", "phone:7777",
                  "fd7a:115c:a1e0::10:7777", TAILNET + "\nauth sufficient pam_permit.so", TAILNET + " x"):
            rc, out, err = self.need(a)
            self.assertEqual((2, ""), (rc, out), a)
            self.assertIn("--tailnet-phone must be", err)

    def test_openpam_refuses_it_and_says_why(self):
        rc, out, err = self.need(TAILNET, PAMKIND="openpam")
        self.assertEqual((2, ""), (rc, out))
        self.assertIn("cannot skip a line", err)
        self.assertEqual((0, "accepted", ""), self.need("", given=0, PAMKIND="openpam"))


class OwnAddresses(unittest.TestCase):
    def read(self, v4, v6, installed=True):
        with tempfile.TemporaryDirectory() as d:
            if installed:
                p = os.path.join(d, "tailscale")
                with open(p, "w") as f:
                    f.write("#!/bin/sh\ncase \"$1 $2\" in 'ip -4') a=%s;; 'ip -6') a=%s;; esac\n"
                            "[ -n \"$a\" ] || { echo 'no current Tailscale IPs' >&2; exit 1; }\necho \"$a\"\n"
                            % (shlex.quote(v4), shlex.quote(v6)))
                os.chmod(p, 0o755)
            r = bash("PATH=%s:/usr/bin:/bin; [ %d = 1 ] || PATH=%s\nread_tailnet_self; echo \"$TAILNET_SELF\""
                     % (shlex.quote(d), installed, shlex.quote(d)))
            return r.returncode, r.stdout.strip(), r.stderr

    def test_one_or_both_families(self):
        self.assertEqual((0, "100.64.0.7,fd7a:115c:a1e0::7", ""), self.read("100.64.0.7", "fd7a:115c:a1e0::7"))
        self.assertEqual((0, "100.64.0.7", ""), self.read("100.64.0.7", ""))
        self.assertEqual((0, "fd7a:115c:a1e0::7", ""), self.read("", "fd7a:115c:a1e0:0::7"))

    def test_no_tailscale_no_address_or_a_wrong_one_exits_2(self):
        for args, why in (((("", "", False)), "not installed"), (("", ""), "no Tailscale address"),
                          (("192.0.2.7", ""), "ranges"), (("100.64.0.7", "fd00::7"), "ranges"),
                          (("100.64.0.7\n100.64.0.8", ""), "ranges"), (("fd7a:115c:a1e0::7", ""), "ranges")):
            rc, out, err = self.read(*args)
            self.assertEqual((2, ""), (rc, out), args)
            self.assertIn(why, err)

    def test_only_a_bare_address_is_one(self):
        # python's IPv6Address takes a zone id, and says the address is inside the range.
        for v4, v6 in (("", "fd7a:115c:a1e0::7%eth0"), ("100.64.0.7", "fd7a:115c:a1e0::7%1"), ("100.64.0.7%eth0", ""),
                       ("", "[fd7a:115c:a1e0::7]"), ("100.64.0.7/32", ""), ("100.64.0.7,100.64.0.8", ""),
                       ("100.64.0.7 ", ""), ("", "fd7a:115c:a1e0::7%")):
            rc, out, err = self.read(v4, v6)
            self.assertEqual((2, ""), (rc, out), (v4, v6))
            self.assertIn("not one bare address", err)


class AfterPairing(unittest.TestCase):
    """setup --tailnet once paired: the phone reported an address, but does it answer there?"""

    def adopt(self, reported, answers_on_try):
        """adopt_tailnet_addr with a stand-in probe script that finds the new key on try N (0: never)."""
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "tailnet"), "w") as f:
                f.write(reported)
            with open(os.path.join(d, "sudostamp-probe.sh"), "w") as f:
                f.write('echo "$PAM_USER $*" >> %s/calls\n[ "$(cat "${3#keys=}/$PAM_USER.keys")" = "THE KEY" ] || exit 1\n'
                        '[ "$(grep -c . %s/calls)" = %d ]\n' % (d, d, answers_on_try))
            r = bash("HERE=%s; ROOT_TMP=%s; TAILNET=1; JSON=1; exec 3>&1 1>&2\nadopt_tailnet_addr 'THE KEY'\n"
                     'jline addr "$TAILNET_ADDR"; trap - EXIT' % (d, d))
            self.assertEqual(0, r.returncode, r.stderr)
            event, addr = (json.loads(l) for l in r.stdout.splitlines())
            calls = []
            if os.path.exists(os.path.join(d, "calls")):
                with open(os.path.join(d, "calls")) as f:
                    calls = [l.split() for l in f]
            self.assertEqual(("tailnet", "ok"), (event["step"], event["status"]))
            self.assertIn(event["text"], r.stderr)          # the person reads what the app does
            return addr["addr"], event["text"], calls, d

    def test_a_phone_that_answers_over_the_tailnet_is_kept(self):
        for t in (1, 2):
            addr, text, calls, d = self.adopt(TAILNET + "\n" + TAILNET6 + "\n", t)
            self.assertEqual(TAILNET, addr)
            self.assertIn("will be reached over Tailscale, at " + TAILNET, text)
            self.assertEqual([["nobody", "check", "phone=" + TAILNET, "keys=%s/newkey" % d]] * t, calls)

    def test_one_that_does_not_is_lan_only_and_says_what_to_do(self):
        addr, text, calls, _ = self.adopt(TAILNET + "\n", 0)
        self.assertEqual("", addr)
        self.assertEqual(2, len(calls))
        self.assertNotIn("will be reached", text)
        for part in ("LAN only", "the phone did not answer over Tailscale", "Turn on Tailscale for this computer on the phone",
                     "pair again", "rerun setup --tailnet"):
            self.assertIn(part, text)

    def test_one_that_reported_none_is_not_dialled(self):
        addr, text, calls, _ = self.adopt("", 1)
        self.assertEqual(("", []), (addr, calls))
        self.assertIn("Tailscale was off while pairing", text)


class Readers(unittest.TestCase):
    """The block taken apart again: `apply` with no address, `doctor`, and taking the block out."""

    def with_pam(self, text, script, **env):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "sudo")
            with open(p, "w") as f:
                f.write("#%PAM-1.0\nauth sufficient x.so ssh_agent_addr=203.0.113.9:1\n" + text + "auth include system-auth\n")
            return bash("pam_target() { echo %s; }\n%s" % (shlex.quote(p), script), **env)

    def test_an_update_keeps_both_addresses(self):
        show = 'echo "$(phone_in_block)|$(tailnet_in_block)"'
        for t in (TAILNET, TAILNET6, ""):
            self.assertEqual("%s|%s\n" % (LAN, t), self.with_pam(block(LAN, t), show).stdout)
        # Not a tailnet address: handed on as it is, so that need_tailnet_phone refuses it.
        bad = block(LAN, TAILNET).replace("ssh_agent_addr=" + TAILNET, "ssh_agent_addr=203.0.113.5:1")
        self.assertEqual(LAN + "|203.0.113.5:1\n", self.with_pam(bad, show).stdout)

    def test_taking_the_block_out_leaves_the_rest_and_damage_is_refused(self):
        b = block(LAN, TAILNET)
        r = self.with_pam(b, 'without_block "$(pam_target)"')
        self.assertEqual((0, "#%PAM-1.0\nauth sufficient x.so ssh_agent_addr=203.0.113.9:1\nauth include system-auth\n"),
                         (r.returncode, r.stdout))
        for damaged in (b.replace(END, ""), b.replace(BEGIN, ""), b + b):
            self.assertNotEqual(0, self.with_pam(damaged, 'without_block "$(pam_target)" >/dev/null').returncode)

    def doctor(self, text, answering):
        """doctor --json's checks by id (the first of each), with only [answering] offering the pinned key."""
        r = self.with_pam(text, """
FAMILY=debian; JSON=1
find_pam_rssh() { return 1; }
sudoers_unreadable() { return 1; }; sudo_auths_as_root() { return 1; }
phone_reachable() { case " %s " in *" $1 "*) ;; *) return 1 ;; esac; }
phone_offers() { phone_reachable "$1"; }
python3() { case "$*" in *discover*) return 1 ;; *) command python3 "$@" ;; esac; }
cmd_doctor""" % " ".join(answering))
        return {c["id"]: c for c in reversed(json.loads(r.stdout)["checks"])}

    def test_doctor_accepts_the_block_and_either_address(self):
        two = block(LAN, TAILNET)
        for answering, says in (((LAN, TAILNET), "so does " + TAILNET), ((LAN,), "does not now"),
                                ((TAILNET,), "answers over the tailnet")):
            c = self.doctor(two, answering)
            self.assertEqual("ok", c["pam-block"]["status"], c["pam-block"])
            self.assertEqual("ok", c["phone"]["status"], c["phone"])
            self.assertIn(says, c["phone"]["text"])
        c = self.doctor(two, ())
        self.assertEqual("fail", c["phone"]["status"])
        self.assertIn("setup --tailnet", c["phone"]["fix"])
        c = self.doctor(block(LAN), (LAN,))
        self.assertEqual("phone: %s answers within 4 s and offers nobody's pinned key" % LAN, c["phone"]["text"])

    def test_doctors_fixes_keep_the_tailnet_address(self):
        two = block(LAN, TAILNET)
        c = self.doctor(two.replace("budget=1.5", "budget=1.0"), (LAN,))
        self.assertEqual("warn", c["pam-block"]["status"])
        self.assertTrue(c["pam-block"]["fix"].endswith(" apply --phone %s --tailnet-phone %s" % (LAN, TAILNET)), c)
        c = self.doctor(two.replace("ssh_agent_addr=" + TAILNET, "ssh_agent_addr=203.0.113.5:1"), (LAN,))
        self.assertEqual("fail", c["pam-block"]["status"])
        self.assertNotIn("203.0.113.5", c["pam-block"]["fix"])


if __name__ == "__main__":
    unittest.main()
