#!/usr/bin/env python3
"""Pair with a SudoStamp phone, or find one on the LAN. Run by tools/install.sh.

    pair.py discover                       print "address:port<TAB>name" for each phone found
    pair.py pair --phone ADDR [--label L] [--addr-out FILE] [--attest-out FILE]
                 [--require-attestation] [--check-revocation] [--json-fd N] [--fail-out FILE]
                 [--tailnet-self ADDR[,ADDR] [--tailnet-out FILE]]
                                           pair; print the verified key line on stdout, and
                                           write the address to keep for the phone to FILE

Pairing is numeric comparison with a commitment (protocol version 2, written up in
app/src/main/java/com/ritwick/sudostamp/Pairing.kt). The phone makes a key for this computer and
commits to it, to its nonce, to the address we reached it at and to the address we should keep,
before it sees our random nonce; once both are revealed, phone and computer each derive a
6-digit code. The person types the code the PHONE shows; only an exact match pins the key.
Someone between the two cannot make the codes agree except by a one-in-a-million guess per
attempt, and every attempt costs the person a tap on the phone and a typed code here. And
because the phone states the address it was reached at, a relay that answered in the phone's
place -- even one passing every byte through unchanged -- is refused: its address is not the
phone's.

Afterwards the phone is asked for the key's hardware attestation (attest-v1, only while the
pairing is open) and tools/attest.py checks it against Google's roots: "Key attested: StrongBox",
"Key attested: TEE" or "Key NOT hardware-attested (why)". A chain that is Google's but says
software, or is for another key or pairing, refuses the pairing; one that cannot be checked
(emulator, old phone, no openssl) only warns, unless --require-attestation. --attest-out FILE
receives "<key fingerprint> TAB <that line>" for `install.sh status`. Nothing is fetched from
the network unless --check-revocation is given.

Pairing by QR code (qr-v1, 1.7; same file in the app) replaces the person comparing codes with a
secret the computer showed in a QR code and the phone scanned: `pair --qr-secret-file F` proves
it to the phone and checks the phone's proof, both bound to the address dialled, and needs no
typing. `discover --qr-stdin` reads that secret from stdin and marks the phone that scanned it
(pair-qr-hello). The secret is never on a command line: those are world-readable.

With --tailnet-self (this computer's own tailnet addresses, at most one IPv4 in 100.64.0.0/10 and
one IPv6 in fd7a:115c:a1e0::/48; the caller finds them, this file never runs `tailscale`) pairing
is version 4: the addresses of both ends go inside the transcript, the phone asks the person
whether to accept this computer over Tailscale, and --tailnet-out FILE receives the phone's own
endpoints, one per line, IPv4 first (empty if it has none). A phone that cannot do version 4 is
refused, never paired with less.

Prompts go to stderr and the typed code is read from stdin, so `install.sh` can capture the
key line from stdout. With --json-fd N (install.sh setup --json) the question is also written to
fd N as one JSON line, {"v":1,"ask":"code",...}, which the caller answers on stdin like a person
would; --fail-out FILE receives the reason of a refused or failed pairing. Python standard library only: this runs as root (with -I).
"""
import argparse
import base64
import hashlib
import hmac
import importlib.util
import json
import ipaddress
import os
import re
import socket
import struct
import sys
import time

AGENTC_EXTENSION = 27
AGENT_SUCCESS, AGENT_FAILURE = 6, 5
EXT_COMMIT = b"pair-commit-v2@sudostamp"
EXT_REVEAL = b"pair-reveal-v2@sudostamp"
EXT_DONE = b"pair-done-v2@sudostamp"
EXT_ATTEST = b"attest-v1@sudostamp"
COMMIT_TAG = b"sudostamp-pair-commit-v2\x00"
CODE_TAG = b"sudostamp-pair-code-v2\x00"
# Pairing v3 (2.0): the computer's host key H rides the reveal (code mode) or the commit (QR mode),
# so the phone can later tell secret requests from this computer (tools/secret.py) from ones made
# in its name. Pairing.kt has the why. Without --host-key-pub, or with a phone older than 2.0, v2.
EXT_REVEAL_V3 = b"pair-reveal-v3@sudostamp"
CODE_TAG_V3 = b"sudostamp-pair-code-v3\x00"
EXT_QR_COMMIT_V2 = b"pair-qr-v2@sudostamp"
QR_C_TAG_V2 = b"sudostamp-qr-commit-v2\x00"
# Pairing v4: tailnet addresses. With --tailnet-self this computer sends its own (Th) and the phone
# answers with its own (Tp), both inside the transcript: the phone commits to Tp, and the code (or
# the QR secret's MACs) covers both. Pairing.kt has the why and the exact messages.
EXT_COMMIT_V4 = b"pair-commit-v4@sudostamp"
EXT_REVEAL_V4 = b"pair-reveal-v4@sudostamp"
EXT_QR_COMMIT_V4 = b"pair-qr-v4@sudostamp"
COMMIT_TAG_V4 = b"sudostamp-pair-commit-v4\x00"
CODE_TAG_V4 = b"sudostamp-pair-code-v4\x00"
QR_C_TAG_V4 = b"sudostamp-qr-commit-v4\x00"
QR_P_TAG_V4 = b"sudostamp-qr-phone-v4\x00"
TAILNETS = {4: ipaddress.ip_network("100.64.0.0/10"), 6: ipaddress.ip_network("fd7a:115c:a1e0::/48")}
PHONE_PORT = 7777                 # the app's port (AgentService.PORT)
ATTEST_TAG = b"sudostamp-attest-challenge-v1\x00"
EXT_QR_HELLO = b"pair-qr-hello-v1@sudostamp"
EXT_QR_COMMIT = b"pair-qr-v1@sudostamp"
EXT_QR_DONE = b"pair-qr-done-v1@sudostamp"
QR_HELLO_TAG = b"sudostamp-qr-hello-v1\x00"
QR_HR_TAG = b"sudostamp-qr-hello-reply-v1\x00"
QR_C_TAG = b"sudostamp-qr-commit-v1\x00"
QR_P_TAG = b"sudostamp-qr-phone-v1\x00"
QR_D_TAG = b"sudostamp-qr-done-v1\x00"
QR_SECRET = 16
NONCE = 32
ENDPOINT = 18                     # 16 address bytes (IPv4 as ::ffff:a.b.c.d) + 2 port bytes
SERVICE = "_sudostamp._tcp.local."


def say(msg=""):
    print(msg, file=sys.stderr, flush=True)


WHY = ""          # the reason of a failure that has already been said on stderr (sys.exit(1))


def ask_json(fd, text):
    """The question, as one JSON line on fd (setup --json), next to the human prompt."""
    line = json.dumps({"v": 1, "ask": "code", "text": text}, separators=(",", ":")) + "\n"
    try:
        os.write(fd, line.encode("ascii"))
    except OSError:
        pass


def s(b):
    return struct.pack(">I", len(b)) + b


def take(buf, o):
    if o + 4 > len(buf):
        raise ValueError("truncated")
    n = struct.unpack(">I", buf[o:o + 4])[0]
    if o + 4 + n > len(buf):
        raise ValueError("truncated")
    return buf[o + 4:o + 4 + n], o + 4 + n


def commitment(key, np_, dialled, stable):
    return hashlib.sha256(COMMIT_TAG + s(key) + s(np_) + s(dialled) + s(stable)).digest()


def code(key, np_, nh, dialled, stable, host=None):
    if host is None:
        h = hashlib.sha256(CODE_TAG + s(key) + s(np_) + s(nh) + s(dialled) + s(stable))
    else:
        h = hashlib.sha256(CODE_TAG_V3 + s(key) + s(np_) + s(nh) + s(dialled) + s(stable) + s(host))
    return digits(h.digest())


def digits(h):
    return "%06d" % (int.from_bytes(h[:8], "big") % 1000000)


def tailnet_encode(addrs):
    """The one encoding of a device's tailnet addresses (Tailnet.encode in the app): at most one
    IPv4 then at most one IPv6 address, each its raw bytes as an SSH string; none is b"".
    ValueError for anything else."""
    addrs = sorted(addrs, key=lambda a: a.version)
    if len({a.version for a in addrs}) != len(addrs) or any(a not in TAILNETS[a.version] for a in addrs):
        raise ValueError("not tailnet addresses")
    return b"".join(s(a.packed) for a in addrs)


def tailnet_decode(b):
    """The addresses in b; ValueError for anything tailnet_encode would not have written."""
    addrs, o = [], 0
    while o < len(b):
        raw, o = take(b, o)
        addrs.append(ipaddress.ip_address(raw))     # ValueError unless 4 or 16 bytes
    if tailnet_encode(addrs) != b:                  # wrong order, too
        raise ValueError("not canonical")
    return addrs


def tailnet_self(text):
    """--tailnet-self: this computer's own tailnet addresses, comma-separated, one or two."""
    addrs = [ipaddress.ip_address(t) for t in text.split(",")]
    if "%" in text:
        raise ValueError("an address with a zone")
    return tailnet_encode(addrs)


def commitment_v4(key, np_, dialled, stable, tp):
    return hashlib.sha256(framed(COMMIT_TAG_V4, key, np_, dialled, stable, tp)).digest()


def code_v4(key, np_, nh, dialled, stable, host, th, tp):
    return digits(hashlib.sha256(framed(CODE_TAG_V4, key, np_, nh, dialled, stable, host, th, tp)).digest())


def attest_challenge(np_, dialled, stable):
    """What the Keystore was told to sign into the key's attestation (Pairing.attestChallenge)."""
    return hashlib.sha256(ATTEST_TAG + s(np_) + s(dialled) + s(stable)).digest()


def framed(tag, *parts):
    return tag + b"".join(s(p) for p in parts)


def qr_hello(secret):
    return hashlib.sha256(framed(QR_HELLO_TAG, secret)).digest()


def qr_hello_reply_mac(secret, nq, nc):
    return hmac.new(secret, framed(QR_HR_TAG, nq, nc), hashlib.sha256).digest()


def qr_commit_mac(secret, nh, nc, reached, host=None):
    if host is None:
        return hmac.new(secret, framed(QR_C_TAG, nh, nc, reached), hashlib.sha256).digest()
    return hmac.new(secret, framed(QR_C_TAG_V2, nh, nc, reached, host), hashlib.sha256).digest()


def qr_commit_mac_v4(secret, nh, nc, reached, host, th):
    return hmac.new(secret, framed(QR_C_TAG_V4, nh, nc, reached, host, th), hashlib.sha256).digest()


def qr_phone_mac_v4(secret, nh, nc, key, np_, dialled, stable, tp):
    return hmac.new(secret, framed(QR_P_TAG_V4, nh, nc, key, np_, dialled, stable, tp), hashlib.sha256).digest()


def host_key_pub(text):
    """--host-key-pub: 130 hex digits, an uncompressed P-256 point (0x04 || X || Y). Shape only:
    the phone checks it is on the curve and refuses the reveal or commit otherwise."""
    try:
        b = bytes.fromhex(text.strip())
    except ValueError:
        return None
    return b if len(b) == 65 and b[0] == 4 else None


def older_phone():
    # A refusal is all a phone older than 2.0 sends, and all a middle party needs to send too, so
    # this cannot tell them apart. Either way the phone holds no host key: secrets stay refused
    # (fail closed), sudo works as before.
    say("  The phone refused the 2.0 pairing: paired for sudo only. If its app is older than 2.0,")
    say("  update it; if not, something on this network interfered. Pair again to use")
    say("  `sudostamp input`.")


NO_TP = ("  The phone has no Tailscale address right now, so it is paired for this network only. To approve "
         "away from home too, connect Tailscale on the phone and pair again.")
NO_V4 = ("the phone refused to pair with tailnet addresses. If its app is up to date, check its screen "
         "(for a 6-digit code: tap 'Pair a computer' first), then start again. An older app cannot do "
         "this: update it, or pair without --tailnet-self. NOTHING was pinned.")


def qr_phone_mac(secret, nh, nc, key, np_, dialled, stable):
    return hmac.new(secret, framed(QR_P_TAG, nh, nc, key, np_, dialled, stable), hashlib.sha256).digest()


def qr_hello_on(ag, secret):
    """pair-qr-hello on an open connection: the phone's nonce for this connection if the phone
    PROVES it holds the secret, else None. Anything can answer SUCCESS; only the phone that
    scanned the code can answer with this MAC."""
    nq = os.urandom(NONCE)
    r = ag.ext(EXT_QR_HELLO, s(qr_hello(secret)) + s(nq), limit=256)
    if r is None:
        return None
    try:
        nc, o = take(r, 0)
        mac, o = take(r, o)
    except ValueError:
        return None
    if len(nc) != NONCE or o != len(r) or not hmac.compare_digest(mac, qr_hello_reply_mac(secret, nq, nc)):
        return None
    return nc


def qr_done_mac(secret, nh, key):
    return hmac.new(secret, framed(QR_D_TAG, nh, key), hashlib.sha256).digest()


def qr_secret(text):
    """The secret as the desktop writes it: canonical unpadded base64url of exactly QR_SECRET
    bytes, or None."""
    t = text.strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{22}", t):
        return None
    try:
        b = base64.urlsafe_b64decode(t + "==")
    except ValueError:
        return None
    if len(b) != QR_SECRET or base64.urlsafe_b64encode(b).decode().rstrip("=") != t:
        return None
    return b


def endpoint(sockaddr):
    """A socket address as the phone encodes it (Net.endpoint): bytes, so the IPv6 spellings
    of Java and Python never have to agree."""
    host, port = sockaddr[0], sockaddr[1]
    a = ipaddress.ip_address(host.split("%")[0])
    if a.version == 4:
        packed = b"\x00" * 10 + b"\xff\xff" + a.packed
    else:
        packed = a.packed
    return packed + struct.pack(">H", port)


def endpoint_text(ep):
    """'1.2.3.4:7777' or '[fd00::1]:7777' for an encoded endpoint."""
    a = ipaddress.IPv6Address(ep[:16])
    port = struct.unpack(">H", ep[16:])[0]
    if a.ipv4_mapped:
        return "%s:%d" % (a.ipv4_mapped, port)
    return "[%s]:%d" % (a, port)


def keepable(ep):
    """Whether an encoded endpoint may go into sudo's configuration: a LAN literal that
    pam_rssh can dial without help -- RFC 1918 IPv4, a unique-local IPv6 address, or loopback
    (tests). Not link-local: it would need an interface name, which a phone cannot know."""
    a = ipaddress.IPv6Address(ep[:16])
    if struct.unpack(">H", ep[16:])[0] == 0:
        return False
    if a.ipv4_mapped:
        v4 = a.ipv4_mapped
        return any(v4 in ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"))
    return a in ipaddress.ip_network("fc00::/7") or a == ipaddress.IPv6Address("::1")


def valid_key(blob):
    """Exactly what the app makes: one ecdsa-sha2-nistp256 key, an uncompressed point."""
    try:
        t, o = take(blob, 0)
        c, o = take(blob, o)
        q, o = take(blob, o)
    except ValueError:
        return False
    return (t, c) == (b"ecdsa-sha2-nistp256", b"nistp256") and len(q) == 65 and q[0] == 4 and o == len(blob)


def split_addr(addr):
    """'1.2.3.4:7777' or '[fd00::1]:7777' -> (host, port)."""
    host, port = addr.rsplit(":", 1)
    return host.strip("[]"), int(port)


class Agent:
    # 30 s: the phone makes a new Keystore key while answering pair-commit, and StrongBox key
    # generation can take seconds. 10 s timed out on a loaded machine.
    def __init__(self, addr, timeout=30):
        host, port = split_addr(addr)
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)

    def identities(self):
        """The key blobs the agent lists (REQUEST_IDENTITIES)."""
        self.sock.sendall(struct.pack(">IB", 1, 11))
        n = struct.unpack(">I", self.rx(4))[0]
        if not 5 <= n <= 65536:
            raise ConnectionError("implausible answer")
        body = self.rx(n)
        if body[0] != 12:
            raise ConnectionError("not an identities answer")
        count, o, keys = struct.unpack(">I", body[1:5])[0], 5, []
        for _ in range(min(count, 64)):
            k, o = take(body, o)
            _, o = take(body, o)
            keys.append(k)
        return keys

    def rx(self, n):
        b = b""
        while len(b) < n:
            c = self.sock.recv(n - len(b))
            if not c:
                raise ConnectionError("the phone closed the connection")
            b += c
        return b

    def ext(self, name, payload, limit=4096):
        msg = bytes([AGENTC_EXTENSION]) + s(name) + payload
        self.sock.sendall(struct.pack(">I", len(msg)) + msg)
        n = struct.unpack(">I", self.rx(4))[0]
        if not 1 <= n <= limit:
            raise ConnectionError("implausible answer from the phone")
        body = self.rx(n)
        if body[0] != AGENT_SUCCESS:
            return None
        return body[1:]

    def close(self):
        self.sock.close()


def read_line():
    """One line from fd 0, byte by byte. sys.stdin would buffer ahead and swallow the answers
    install.sh reads next (e.g. a scripted "yes"), so read only up to the newline."""
    out = b""
    while True:
        c = os.read(0, 1)
        if not c or c == b"\n":
            return out.decode("ascii", "replace")
        out += c


def load_attest():
    """tools/attest.py next to this file, or None. Loaded by path: `python3 -I` has no script
    directory on sys.path. No bytecode: root must not write into a user's checkout."""
    sys.dont_write_bytecode = True
    try:
        spec = importlib.util.spec_from_file_location(
            "sudostamp_attest", os.path.join(os.path.dirname(os.path.abspath(__file__)), "attest.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    except (OSError, ImportError, SyntaxError):
        return None


def request_chain(ag, expected):
    """attest-v1 on an open connection: the certificates (DER, leaf first), or a reason string."""
    try:
        r = ag.ext(EXT_ATTEST, b"", limit=32768)
    except (OSError, ConnectionError) as e:
        return "the phone did not answer the attestation request (%s)" % e
    if r is None:
        return "the phone sent no attestation: the app is older than 1.5, or this phone cannot attest"
    try:
        said, o = take(r, 0)
        chain = []
        while o < len(r):
            der, o = take(r, o)
            chain.append(der)
    except ValueError:
        return "the phone's attestation answer was malformed"
    if said != expected:
        return "the phone's attestation answer is for another pairing"
    return chain


def attestation(a, chain, key, np_, dialled, stable):
    """The verdict (attest.Result) for what the phone sent, with a.require_attestation unapplied."""
    mod = load_attest()
    if mod is None:
        return type("R", (), {"verdict": "unverified", "level": None,
                              "line": lambda self: "Key NOT hardware-attested (attestation not checked: tools/attest.py missing)"})()
    if isinstance(chain, str):
        return mod.unverified(chain)
    tmp = os.path.dirname(os.path.abspath(a.attest_out)) if a.attest_out else "/tmp"
    return mod.check(chain, attest_challenge(np_, dialled, stable), key, tmp=tmp,
                     check_revocation=a.check_revocation)


def fingerprint(blob):
    """The way `ssh-keygen -l` writes it: SHA256:<unpadded base64>."""
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def pair_code(a):
    """Numeric comparison (v2): the person types the code the phone shows. Returns the key, the
    phone's nonce, both endpoints, the attestation chain (or why there is none) and, for v4
    (a.tailnet), the phone's tailnet addresses."""
    v4 = a.tailnet is not None
    tp, theirs = b"", []
    global WHY
    label = (a.label or socket.gethostname()).encode("ascii", "replace")[:64]
    try:
        ag = Agent(a.phone)
    except OSError as e:
        sys.exit("cannot reach the phone at %s: %s" % (a.phone, e))
    try:
        # Where WE reached the phone, as the network shows it: what the phone must report.
        reached = endpoint(ag.sock.getpeername())
        c = ag.ext(EXT_COMMIT_V4 if v4 else EXT_COMMIT, s(label))
        if c is None and v4:
            sys.exit(NO_V4)
        if c is None:
            sys.exit("the phone refused to pair. On the phone: tap 'Pair a computer', then run this again.\n"
                     "(A phone app older than 1.4 cannot pair with this installer: update the app.)")
        c, _ = take(c, 0)
        nh = os.urandom(NONCE)
        if v4:
            r = ag.ext(EXT_REVEAL_V4, s(nh) + s(a.host or b"") + s(a.tailnet))
        else:
            r = ag.ext(EXT_REVEAL_V3, s(nh) + s(a.host)) if a.host else None
        if v4:
            pass                # nothing older to try: see NO_V4
        elif a.host and r is None:
            # An app before 2.0 answers FAILURE to a name it does not know and stays where it was;
            # anything else that refused leaves nothing for the v2 reveal either.
            a.host = None
            r = ag.ext(EXT_REVEAL, s(nh))
            if r is not None:
                older_phone()
        elif r is None:
            r = ag.ext(EXT_REVEAL, s(nh))
        if r is None:
            sys.exit("the phone stopped the pairing. Check the phone's screen, then start again.")
        key, o = take(r, 0)
        np_, o = take(r, o)
        dialled, o = take(r, o)
        stable, o = take(r, o)
        if v4:
            tp, o = take(r, o)
            theirs = tailnet_decode(tp)
            if o != len(r):
                raise ValueError("trailing bytes")
    except (OSError, ValueError, ConnectionError) as e:
        sys.exit("pairing failed: %s" % e)
    finally:
        ag.close()

    # The phone must have committed to exactly these values BEFORE it saw ours.
    if len(np_) != NONCE or len(dialled) != ENDPOINT or len(stable) != ENDPOINT or \
            not hmac.compare_digest(commitment_v4(key, np_, dialled, stable, tp) if v4 else
                                    commitment(key, np_, dialled, stable), c):
        sys.exit("the phone's answer does not match its commitment -- NOT pinned. "
                 "Something between this computer and the phone is interfering.")
    if not valid_key(key):
        sys.exit("the phone did not send a SudoStamp key -- NOT pinned.")
    # The phone was dialled at `dialled`; we dialled `reached`. If they differ, what answered us
    # is not the phone but something passing our messages on to it -- which would end up as the
    # address sudo dials for ever.
    if dialled != reached:
        sys.exit("the phone says it was reached at %s, but this computer is talking to %s -- NOT pinned.\n"
                 "Something on this network answered in the phone's place. Pair again, typing the address "
                 "the phone shows." % (endpoint_text(dialled), endpoint_text(reached)))

    expected = code_v4(key, np_, nh, dialled, stable, a.host or b"", a.tailnet, tp) if v4 else \
        code(key, np_, nh, dialled, stable, a.host)
    say("")
    say("  Your phone now shows a 6-digit code.")
    say("  Type it here. (Check the phone says '%s'.)" % label.decode("ascii", "replace"))
    say("")
    if a.json_fd is not None:
        ask_json(a.json_fd, "Type the 6-digit code the phone shows (check it names %s)" %
                 label.decode("ascii", "replace"))
    sys.stderr.write("  Code on the phone: ")
    sys.stderr.flush()
    typed = "".join(ch for ch in read_line() if ch.isdigit())
    # One attempt. A wrong code is not a typo to retry quietly: it can mean the codes really
    # differ, i.e. this computer is not talking to your phone.
    if len(typed) != 6 or not hmac.compare_digest(typed.encode(), expected.encode()):
        say("")
        say("  That is not the code this computer expected. NOTHING was pinned.")
        say("  If you typed it correctly, this computer may not be talking to your phone directly.")
        say("  Start again from the phone ('Pair a computer').")
        WHY = "That is not the code this computer expected. NOTHING was pinned."
        sys.exit(1)

    # Tells the phone to keep the key (as a new computer, until its first approval). Then, on the
    # same connection and while the phone's pairing screen is still open, its attestation.
    chain = "the phone did not answer the attestation request"
    try:
        ag = Agent(a.phone)
        ok = ag.ext(EXT_DONE, s(nh)) is not None
        if ok:
            chain = request_chain(ag, attest_challenge(np_, dialled, stable))
        ag.close()
    except (OSError, ConnectionError):
        ok = False
    if not ok:
        sys.exit("the phone did not confirm the pairing (it may have been cancelled on the phone) -- NOT pinned.")
    # pair-done crossed the network, so the phone cannot take it as proof: it asks the person
    # whether this computer said the codes matched, and lists the key only after their yes.
    say("")
    say("  Codes match. On the phone, tap 'Yes, it said paired' to finish.")
    if v4:
        say("  (To approve away from home too, first turn on 'Also accept this computer over Tailscale'.)"
            if theirs else NO_TP)
    if not wait_listed(a.phone, key, CONFIRM_S, attested=not isinstance(chain, str)):
        sys.exit("the phone did not list this computer's key: it was not confirmed there -- NOT pinned.")
    return key, np_, dialled, stable, chain, theirs


CONFIRM_S = 120      # the phone's own window for the yes (Pairing.CODE_TTL_MS)


def wait_listed(phone, key, seconds, attested=False):
    """True once the phone lists [key] (REQUEST_IDENTITIES), polled about once a second. False when
    the time is up, or as soon as a phone that served this pairing's attestation refuses it: the
    pairing is over there (the person tapped No, or left the screen). That refusal crosses the LAN
    in clear and a party in the middle can fake it, but it only stops the wait: nothing is pinned
    either way. A connection error is not a refusal and the wait goes on."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            ag = Agent(phone, timeout=3)
            try:
                if key in ag.identities():
                    return True
                if attested and ag.ext(EXT_ATTEST, b"", limit=32768) is None:
                    return False
            finally:
                ag.close()
        except (OSError, ValueError, ConnectionError):
            pass
        time.sleep(1)
    return False


def pair_qr(a, secret):
    """qr-v1: both sides prove the secret from the QR code, over where the computer dialled.
    Same returns as pair_code."""
    v4 = a.tailnet is not None
    tp, theirs = b"", []
    try:
        ag = Agent(a.phone)
    except OSError as e:
        sys.exit("cannot reach the phone at %s: %s" % (a.phone, e))
    try:
        reached = endpoint(ag.sock.getpeername())
        # The hello first, on this connection: its nonce is what the commit is bound to.
        nc = qr_hello_on(ag, secret)
        if nc is None:
            sys.exit("the phone at %s did not prove it scanned this computer's code. Scan the code again "
                     "(each one works once, for two minutes)." % a.phone)
        nh = os.urandom(NONCE)
        if v4:
            host = a.host or b""
            r = ag.ext(EXT_QR_COMMIT_V4, s(nh) + s(host) + s(a.tailnet) +
                       s(qr_commit_mac_v4(secret, nh, nc, reached, host, a.tailnet)))
            if r is None:
                sys.exit(NO_V4)
        elif a.host:
            r = ag.ext(EXT_QR_COMMIT_V2, s(nh) + s(a.host) + s(qr_commit_mac(secret, nh, nc, reached, a.host)))
            if r is None:
                # A 2.0 phone spent this connection's nonce on that refusal, so a v1 commit after
                # it is refused too; an older phone ignored the name and still holds it.
                a.host = None
                r = ag.ext(EXT_QR_COMMIT, s(nh) + s(qr_commit_mac(secret, nh, nc, reached)))
                if r is not None:
                    older_phone()
        else:
            r = ag.ext(EXT_QR_COMMIT, s(nh) + s(qr_commit_mac(secret, nh, nc, reached)))
        if r is None:
            sys.exit("the phone refused to pair. It may not be the phone that scanned this computer's code, "
                     "its pairing screen may have closed, or something on this network answered in its place. "
                     "Scan the code again.")
        key, o = take(r, 0)
        np_, o = take(r, o)
        dialled, o = take(r, o)
        stable, o = take(r, o)
        if v4:
            tp, o = take(r, o)
            theirs = tailnet_decode(tp)
        mac, o = take(r, o)
        if v4 and o != len(r):
            raise ValueError("trailing bytes")
        if len(np_) != NONCE or len(dialled) != ENDPOINT or len(stable) != ENDPOINT or \
                not hmac.compare_digest(qr_phone_mac_v4(secret, nh, nc, key, np_, dialled, stable, tp) if v4 else
                                        qr_phone_mac(secret, nh, nc, key, np_, dialled, stable), mac):
            sys.exit("the phone's answer does not prove the code -- NOT pinned. "
                     "Something between this computer and the phone is interfering.")
        if not valid_key(key):
            sys.exit("the phone did not send a SudoStamp key -- NOT pinned.")
        if dialled != reached:
            sys.exit("the phone says it was reached at %s, but this computer is talking to %s -- NOT pinned."
                     % (endpoint_text(dialled), endpoint_text(reached)))
        if ag.ext(EXT_QR_DONE, s(nh) + s(qr_done_mac(secret, nh, key))) is None:
            sys.exit("the phone did not confirm the pairing (it may have been cancelled on the phone) -- NOT pinned.")
        chain = request_chain(ag, attest_challenge(np_, dialled, stable))
    except (OSError, ValueError, ConnectionError) as e:
        sys.exit("pairing failed: %s" % e)
    finally:
        ag.close()
    if a.tailnet:
        # The phone now asks about the addresses this computer offered, and lists the key once the
        # person has answered (PairingSession.qrAsksPerson). With none of its own it does not ask.
        say("")
        say("  Found your phone. On it, choose whether to accept this computer over Tailscale, then tap Finish."
            if theirs else NO_TP)
        if not wait_listed(a.phone, key, CONFIRM_S, attested=not isinstance(chain, str)):
            sys.exit("the phone did not list this computer's key: the pairing was not finished there -- NOT pinned.")
    return key, np_, dialled, stable, chain, theirs


def cmd_pair(a):
    global WHY
    a.host = None
    if a.host_key_pub:
        a.host = host_key_pub(a.host_key_pub)
        if a.host is None:
            sys.exit("--host-key-pub is not an uncompressed P-256 point (130 hex digits starting 04)")
    if a.qr_secret_file:
        try:
            with open(a.qr_secret_file) as f:
                secret = qr_secret(f.readline())
        except OSError as e:
            sys.exit("cannot read the pairing code's secret: %s" % e)
        if secret is None:
            sys.exit("the pairing code's secret is malformed")
        key, np_, dialled, stable, chain, theirs = pair_qr(a, secret)
    else:
        key, np_, dialled, stable, chain, theirs = pair_code(a)

    # Where does the key live? Decided before anything is pinned. A phone that cannot prove it
    # (emulator, old phone, no openssl) is allowed through with a warning unless the person said
    # --require-attestation; a genuine hardware statement that does not fit this pairing, or says
    # "software", is not. Nothing is deleted on the phone from here: the person can remove the
    # computer in the app.
    res = attestation(a, chain, key, np_, dialled, stable)
    say("  " + res.line())
    if res.verdict == "refused" or (a.require_attestation and res.verdict != "attested"):
        say("")
        say("  NOT pinned%s. Nothing on this computer was changed." %
            (" (--require-attestation)" if res.verdict != "refused" else ""))
        say("  The phone still lists this computer; remove it in the app (Computers) if you do not want it.")
        WHY = "The key was NOT pinned: " + res.line()
        sys.exit(1)
    if a.attest_out:
        with open(a.attest_out, "w") as f:
            f.write("%s\t%s\n" % (fingerprint(key), res.line()))

    # The address to keep: the phone's stable one (it survives DHCP changes), if it is a LAN
    # address this computer can actually reach and the phone answers there with this key.
    keep = endpoint_text(dialled)
    if stable != dialled and keepable(stable):
        try:
            probe = Agent(endpoint_text(stable), timeout=3)
            if key in probe.identities():
                keep = endpoint_text(stable)
            probe.close()
        except (OSError, ValueError, ConnectionError):
            pass
    if a.addr_out:
        with open(a.addr_out, "w") as f:
            f.write(keep + "\n")
    if a.tailnet_out:
        with open(a.tailnet_out, "w") as f:
            f.write("".join(endpoint_text(endpoint((str(t), PHONE_PORT))) + "\n" for t in theirs))
    say("  Paired." if a.qr_secret_file else "  Codes match: paired.")
    print("ecdsa-sha2-nistp256 %s sudostamp" % base64.b64encode(key).decode())


# ------------------------------------------------------------------ discovery
# Finding _sudostamp._tcp on the LAN. Shaped by how Android's own mDNS responder behaves
# (AOSP MdnsRecordRepository, and a capture against a real phone):
#   - it never answers "legacy unicast" queries from an ordinary port (RFC 6762 6.7);
#   - it answers ordinary (QM) queries by multicast, but skips any record it multicast in the
#     last second -- e.g. its own announcement, or another host's query just before ours;
#   - it announces the service three times, ~0.4 s apart, the moment it starts advertising.
# So: ask avahi if it runs (it owns 5353 and caches everything); otherwise listen on 5353
# for the whole window, which catches the announcements, and repeat the query every 1.5 s,
# alternating QM and QU (unicast-reply requested), so no attempt lands inside that second.
# Nothing found here is trusted: an address only ever leads to the pairing above, which the
# person verifies with the code.

def qname(name):
    out = b""
    for part in name.rstrip(".").split("."):
        out += bytes([len(part)]) + part.encode()
    return out + b"\x00"


def read_name(msg, o, depth=0):
    labels = []
    while True:
        if o >= len(msg) or depth > 10:
            raise ValueError("bad name")
        n = msg[o]
        if n == 0:
            return ".".join(labels) + ".", o + 1
        if n & 0xC0 == 0xC0:
            ptr = struct.unpack(">H", msg[o:o + 2])[0] & 0x3FFF
            rest, _ = read_name(msg, ptr, depth + 1)
            return ".".join(labels + [rest.rstrip(".")]) + ".", o + 2
        labels.append(msg[o + 1:o + 1 + n].decode("utf-8", "replace"))
        o += 1 + n


def stable_address(v4, v6, port):
    """Which address to keep for the phone: "host:port" ("[fd..]:7777" for IPv6).

    The same rule as Net.stableHostPort in the app: a unique-local IPv6 address whose 64-bit
    interface identifier equals the link-local address's is the phone's stable one (built from
    its Wi-Fi hardware address; Android's temporary addresses are random). It survives the
    router handing out a new IPv4 lease, which sudo's config cannot follow: pam_rssh takes a
    literal address. Otherwise the IPv4 address."""
    try:
        addrs = [ipaddress.IPv6Address(a) for a in v6]
    except ValueError:
        addrs = []
    ll = next((a for a in addrs if a.is_link_local), None)
    if ll:
        iid = ll.packed[8:]
        ula = ipaddress.ip_network("fc00::/7")
        for a in addrs:
            if a in ula and a.packed[8:] == iid:
                return "[%s]:%d" % (a, port)
    return "%s:%d" % (v4, port)


def parse(msg, ptrs, srvs, addrs, addrs6=None):
    qd, an, ns, ar = struct.unpack(">HHHH", msg[4:12])
    o = 12
    for _ in range(qd):
        _, o = read_name(msg, o)
        o += 4
    for _ in range(an + ns + ar):
        name, o = read_name(msg, o)
        rtype, _, _, rdlen = struct.unpack(">HHIH", msg[o:o + 10])
        o += 10
        rd = msg[o:o + rdlen]
        if rtype == 12:                                   # PTR
            target, _ = read_name(msg, o)
            if name.lower() == SERVICE:
                ptrs.add(target)
        elif rtype == 33 and rdlen >= 7:                  # SRV
            port = struct.unpack(">H", rd[4:6])[0]
            host, _ = read_name(msg, o + 6)
            srvs[name] = (host, port)
        # rdlen is what the sender CLAIMS; rd is what arrived. A datagram cut short claimed 4 and
        # carried 2, and inet_ntoa's OSError (which via_mdns does not catch) ended discovery for
        # everyone: one packet from any host on the LAN was enough. Found by test_fuzz_pair.py.
        elif rtype == 1 and rdlen == 4 and len(rd) == 4:                   # A
            addrs.setdefault(name.lower(), socket.inet_ntoa(rd))
        elif rtype == 28 and rdlen == 16 and len(rd) == 16 and addrs6 is not None:   # AAAA
            addrs6.setdefault(name.lower(), set()).add(socket.inet_ntop(socket.AF_INET6, rd))
        o += rdlen


def via_avahi(timeout):
    """[(address:port, name)] from avahi-browse; [] if avahi is missing or finds nothing."""
    import shutil
    import subprocess
    exe = shutil.which("avahi-browse")
    if not exe:
        return []
    try:
        out = subprocess.run([exe, "-rtp", "-k", "_sudostamp._tcp"], capture_output=True,
                             text=True, timeout=timeout + 2).stdout
    except (subprocess.TimeoutExpired, OSError):
        return []
    v4, v6 = {}, {}
    for line in out.splitlines():
        # =;iface;proto;name;type;domain;host;address;port;txt
        f = line.split(";")
        if len(f) < 9 or f[0] != "=":
            continue
        name = re.sub(r"\\(\d{3})", lambda m: chr(int(m.group(1))), f[3])
        if f[2] == "IPv4":
            v4[name] = (f[7], int(f[8]))
        elif f[2] == "IPv6":
            v6.setdefault(name, set()).add(f[7].split("%")[0])
    return [(stable_address(a, v6.get(n, ()), port), n) for n, (a, port) in v4.items()]


def mdns_socket():
    """Port 5353, sharing it with avahi, browsers and the like, in the mDNS group."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
    sock.bind(("", 5353))
    mreq = socket.inet_aton("224.0.0.251") + socket.inet_aton("0.0.0.0")
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
    return sock


def resolved(ptrs, srvs, addrs, addrs6):
    found = []
    for inst in sorted(ptrs):
        if inst in srvs:
            host, port = srvs[inst]
            ip = addrs.get(host.lower())
            if ip:
                found.append((stable_address(ip, addrs6.get(host.lower(), ()), port),
                              inst[:-len(SERVICE)].rstrip(".").replace("\\032", " ")))
    return found


def via_mdns(timeout, on_tick=None):
    """Listen on 5353 for up to `timeout` s, querying every 1.5 s; return as soon as found."""
    try:
        sock = mdns_socket()
    except OSError:
        return []
    q = qname(SERVICE)
    queries = [struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0) + q + struct.pack(">HH", 12, cls)
               for cls in (1, 0x8001)]                       # QM, then QU
    ptrs, srvs, addrs, addrs6 = set(), {}, {}, {}
    end = time.time() + timeout
    next_query, n = 0.0, 0
    try:
        while time.time() < end:
            now = time.time()
            if now >= next_query:
                sock.sendto(queries[n % 2], ("224.0.0.251", 5353))
                n += 1
                next_query = now + 1.5
                if on_tick:
                    on_tick()
            sock.settimeout(max(0.05, min(next_query, end) - time.time()))
            try:
                msg, _ = sock.recvfrom(9000)
            except socket.timeout:
                continue
            try:
                parse(msg, ptrs, srvs, addrs, addrs6)
            except (ValueError, struct.error, IndexError):
                continue
            # Implausible answers are dropped HERE, so a bogus early answer cannot end the wait
            # before the real phone is heard.
            found = [f for f in resolved(ptrs, srvs, addrs, addrs6) if plausible(f[0])]
            if found:
                return found
    finally:
        sock.close()
    return []


def own_addresses():
    """This computer's own addresses, best effort (a phone cannot share one of them)."""
    out = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            out.add(info[4][0].split("%")[0])
    except OSError:
        pass
    return out


def plausible(addr):
    """Discovery answers are unauthenticated: anything on the network can send them. Pairing
    catches a wrong one, but there is no reason to dial what cannot be a phone on this LAN."""
    try:
        host, port = split_addr(addr)
        ep = endpoint((host, port))
    except (ValueError, OSError):
        return False
    a = ipaddress.ip_address(host)
    return keepable(ep) and not a.is_loopback and host not in own_addresses()


def display_name(name):
    """A discovered name is network text: printable ASCII, one line, bounded."""
    return "".join(ch for ch in name if " " <= ch <= "~")[:64] or "a phone"


def scanned(addr, secret):
    """Whether the phone at addr proves it is the one that scanned the code with this secret."""
    try:
        ag = Agent(addr, timeout=2)
    except OSError:
        return False
    try:
        return qr_hello_on(ag, secret) is not None
    except (OSError, ValueError, ConnectionError):
        return False
    finally:
        ag.close()


QR_PROBES = 8          # phones asked per search, at most: a flood of fake answers cannot stall it


def scanned_all(addrs, secret, budget=3.0):
    """scanned() for each address, in parallel, within budget seconds overall; the set of those
    that proved it. Addresses beyond QR_PROBES are not asked (and so are never marked)."""
    import threading
    found, lock = set(), threading.Lock()

    def probe(a):
        if scanned(a, secret):
            with lock:
                found.add(a)
    threads = [threading.Thread(target=probe, args=(a,), daemon=True) for a in addrs[:QR_PROBES]]
    for t in threads:
        t.start()
    end = time.monotonic() + budget
    for t in threads:
        t.join(max(0.0, end - time.monotonic()))
    with lock:
        return set(found)


def cmd_discover(a):
    secret = None
    if a.qr_stdin:
        secret = qr_secret(read_line())
        if secret is None:
            sys.exit("discover --qr-stdin: no valid secret on stdin")
    found, method = via_avahi(min(a.timeout, 3)), "avahi"
    if not found:
        found, method = via_mdns(a.timeout), "mdns"
    found = list(dict.fromkeys((addr, display_name(name)) for addr, name in found if plausible(addr)))
    proved = scanned_all([addr for addr, _ in found], secret) if secret is not None else set()
    for addr, name in found:
        # A third field "qr": this phone proved it scanned the code (only with --qr-stdin).
        print("%s\t%s%s" % (addr, name, "\tqr" if addr in proved else ""))
    if found and a.verbose:
        print("found via %s" % method, file=sys.stderr)
    return 0 if found else 1


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("pair")
    p.add_argument("--phone", required=True)
    p.add_argument("--label")
    p.add_argument("--addr-out")
    p.add_argument("--attest-out")
    p.add_argument("--require-attestation", action="store_true")
    p.add_argument("--check-revocation", action="store_true")
    p.add_argument("--json-fd", type=int)
    p.add_argument("--fail-out")
    p.add_argument("--qr-secret-file")
    p.add_argument("--host-key-pub", help="this computer's host key (tools/secret.py keygen): pairing v3")
    p.add_argument("--tailnet-self", metavar="ADDR[,ADDR]", help="this computer's own tailnet addresses: pairing v4")
    p.add_argument("--tailnet-out", metavar="FILE", help="receives the phone's tailnet endpoints, one per line")
    d = sub.add_parser("discover")
    d.add_argument("--timeout", type=float, default=3.0)
    d.add_argument("--verbose", action="store_true")
    d.add_argument("--qr-stdin", action="store_true")
    a = ap.parse_args()
    if a.cmd == "pair":
        a.tailnet = None
        if a.tailnet_self is not None:
            try:
                a.tailnet = tailnet_self(a.tailnet_self)
            except ValueError:
                p.error("--tailnet-self takes this computer's own tailnet addresses: at most one IPv4 in "
                        "100.64.0.0/10 and one IPv6 in fd7a:115c:a1e0::/48, separated by a comma")
        elif a.tailnet_out:
            p.error("--tailnet-out needs --tailnet-self")
        try:
            cmd_pair(a)
        except SystemExit as e:
            # What the person was told, for install.sh's final JSON event.
            why = e.code if isinstance(e.code, str) else WHY
            if a.fail_out and why:
                try:
                    with open(a.fail_out, "w") as f:
                        f.write(why)
                except OSError:
                    pass
            raise
    else:
        sys.exit(cmd_discover(a))


if __name__ == "__main__":
    main()
