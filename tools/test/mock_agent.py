#!/usr/bin/env python3
"""A stand-in for the phone, for automated tests ONLY.

Speaks the same ssh-agent messages as the app (REQUEST_IDENTITIES, SIGN_REQUEST, and the
pairing extensions of protocol 2) and signs with throwaway SOFTWARE keys. That is exactly what
the phone exists to avoid, so this never belongs anywhere near a real host:

  - it binds loopback only and refuses anything else;
  - its keys are generated fresh at start (and one more per pairing, as the app does) and
    never written anywhere but --pubkey-out;
  - it behaves according to a mode file, so a test can flip it mid-run:
        approve   sign every request for one of its keys
        nocontext as approve, but refuse context-v1@sudostamp like a phone older than 1.6
        slow      approve, but only after 8 s (an approval that lands late)
        deny      refuse to sign
        stall     accept connections and never answer (a device squatting on the address)
        signstall list the keys as usual, then never answer a SIGN_REQUEST (a peer that passes
                  the reachability probe and goes quiet: what pam_rssh's timeouts are for)
        foreign   list only a key nobody pinned

After pairing it also answers attest-v1 like the app does (only after pair-done, only for the
session's key), with a SOFTWARE chain under a throwaway root: what an emulator sends. The
installer must call that "not hardware-attested", warn and go on, or refuse with
--require-attestation. --attest none answers FAILURE instead, like an app older than 1.5.

What it buys: tools/install.sh, pam_rssh and a real `sudo` can be exercised end to end on every
supported distribution, in CI, with no phone and no finger.

    mock_agent.py --port 7777 --pubkey-out key.pub --mode-file mode
    mock_agent.py --port 7784 --relay-to 127.0.0.1:7783      # pass every byte through
"""
import argparse
import base64
import ipaddress
import os
import socket
import struct
import sys
import threading
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

REQUEST_IDENTITIES, IDENTITIES_ANSWER = 11, 12
SIGN_REQUEST, SIGN_RESPONSE, FAILURE, SUCCESS = 13, 14, 5, 6


def s(b):
    return struct.pack(">I", len(b)) + b


def mpint(n):
    b = n.to_bytes((n.bit_length() + 8) // 8, "big")  # leading 0x00 when the top bit is set
    return s(b)


def recv_exactly(c, n):
    buf = b""
    while len(buf) < n:
        chunk = c.recv(n - len(buf))
        if not chunk:
            raise EOFError
        buf += chunk
    return buf


def new_key():
    key = ec.generate_private_key(ec.SECP256R1())
    point = key.public_key().public_numbers()
    q = b"\x04" + point.x.to_bytes(32, "big") + point.y.to_bytes(32, "big")
    return key, s(b"ecdsa-sha2-nistp256") + s(b"nistp256") + s(q)


def line(blob, comment="sudostamp-mock"):
    return "ecdsa-sha2-nistp256 %s %s\n" % (base64.b64encode(blob).decode(), comment)


def relay(listen, target):
    """A transparent relay: every byte passed through unchanged, both ways. What answering
    discovery in the phone's place, without tampering with anything, looks like."""
    def pipe(a, b):
        try:
            while True:
                d = a.recv(65536)
                if not d:
                    break
                b.sendall(d)
        except OSError:
            pass
        finally:
            for x in (a, b):
                try:
                    x.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
    host, port = target.rsplit(":", 1)
    while True:
        c, _ = listen.accept()
        u = socket.create_connection((host.strip("[]"), int(port)))
        threading.Thread(target=pipe, args=(c, u), daemon=True).start()
        threading.Thread(target=pipe, args=(u, c), daemon=True).start()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=7777)
    ap.add_argument("--pubkey-out")
    ap.add_argument("--mode-file")
    # The key comment to send. Tests use a hostile one (with a newline and a second key) to
    # prove the installer never writes the phone's comment into the pinned-keys file.
    ap.add_argument("--comment", default="sudostamp-mock")
    # Pairing, as the app does it (one exchange; see Pairing.kt). The code the phone would
    # SHOW is written to --code-file, standing in for the person reading the screen; the key
    # made for the computer replaces --pubkey-out.
    ap.add_argument("--code-file")
    # The address the computer should keep (the app's stable address); default: the one dialled.
    ap.add_argument("--stable")
    # Man in the middle: present OUR key to whoever pairs with us, while pairing with the real
    # phone at this address (with a nonce of our choosing), so the real phone shows a code.
    ap.add_argument("--mitm-to")
    ap.add_argument("--attest", choices=("software", "none"), default="software")
    # A relay that passes everything through to this address, changing nothing.
    ap.add_argument("--relay-to")
    # Pairing by QR code: the phone "scanned" the secret in this file (read at each message, so a
    # test can write it late). Without it, the QR messages are refused like an unarmed phone.
    ap.add_argument("--qr-secret-file")
    a = ap.parse_args()
    # Any loopback address: 127.0.0.2 stands in for the phone's second (tailnet) address.
    if a.host != "localhost" and not ipaddress.ip_address(a.host).is_loopback:
        sys.exit("mock_agent binds loopback only")

    srv = socket.socket(socket.AF_INET6 if ":" in a.host else socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((a.host, a.port))
    srv.listen(4)
    if a.relay_to:
        print("relay on %s:%d -> %s" % (a.host, a.port, a.relay_to), flush=True)
        relay(srv, a.relay_to)
        return

    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
    import pair as P                                        # the same derivation as the host
    import attest_fixture as F                              # a software chain under a throwaway root

    first, first_blob = new_key()
    keys = {first_blob: first}                              # blob -> private key
    foreign_blob = new_key()[1]
    if a.pubkey_out:
        with open(a.pubkey_out, "w") as f:
            f.write(line(first_blob))
    print("mock agent on %s:%d" % (a.host, a.port), flush=True)

    def mode():
        if a.mode_file and os.path.exists(a.mode_file):
            return open(a.mode_file).read().strip()
        return "deny"

    session = {}
    hello_nonces = {}

    def ext(body, conn):
        name, o = P.take(body, 1)
        if name in (b"context-v1@sudostamp", "context-v1@sudostamp"):
            # What the probe says this sudo is for (docs/AGENTS-SUDO.md). Logged for the test.
            if mode() == "nocontext":
                return bytes([FAILURE])
            text, _ = P.take(body, o)
            print("context: %s" % text.decode("utf-8", "replace"), flush=True)
            return bytes([SUCCESS])
        if name == P.EXT_COMMIT:
            if session:                                     # one exchange per arming
                session["dead"] = True
                return bytes([FAILURE])
            session["key"], session["blob"] = new_key()     # a key for this computer alone
            session["np"] = os.urandom(32)
            session["d"] = P.endpoint(conn.getsockname())
            session["st"] = P.endpoint(P.split_addr(a.stable)) if a.stable else session["d"]
            if a.mitm_to:                                   # pair with the real phone now
                ag = P.Agent(a.mitm_to)
                c = ag.ext(P.EXT_COMMIT, P.s(b"mitm"))
                r = ag.ext(P.EXT_REVEAL, P.s(os.urandom(32))) if c else None
                ag.close()
                print("mitm: real phone %s" % ("paired with us" if r else "refused"), flush=True)
            return bytes([SUCCESS]) + P.s(P.commitment(session["blob"], session["np"], session["d"], session["st"]))
        if name == P.EXT_REVEAL:
            if not session or session.get("dead") or "nh" in session:
                return bytes([FAILURE])
            nh, _ = P.take(body, o)
            session["nh"] = nh
            if a.code_file:
                with open(a.code_file, "w") as f:
                    f.write(P.code(session["blob"], session["np"], nh, session["d"], session["st"]) + "\n")
            return bytes([SUCCESS]) + P.s(session["blob"]) + P.s(session["np"]) + P.s(session["d"]) + P.s(session["st"])
        if name == P.EXT_DONE:
            nh, _ = P.take(body, o)
            if session.get("dead") or session.get("nh") != nh:
                return bytes([FAILURE])
            keys[session["blob"]] = session["key"]
            session["done"] = True
            if a.pubkey_out:
                with open(a.pubkey_out, "w") as f:
                    f.write(line(session["blob"]))
            print("pairing: done", flush=True)
            return bytes([SUCCESS])
        if name in (P.EXT_QR_HELLO, P.EXT_QR_COMMIT, P.EXT_QR_DONE):
            secret = None
            if a.qr_secret_file and os.path.exists(a.qr_secret_file):
                secret = P.qr_secret(open(a.qr_secret_file).read())
            if secret is None:
                return bytes([FAILURE])
            if name == P.EXT_QR_HELLO:
                tag, o = P.take(body, o)
                nq, _ = P.take(body, o)
                if session.get("dead") or not P.hmac.compare_digest(tag, P.qr_hello(secret)) or len(nq) != 32:
                    return bytes([FAILURE])
                nc = os.urandom(32)
                hello_nonces[id(conn)] = nc                 # this connection's, spent by its commit
                return bytes([SUCCESS]) + P.s(nc) + P.s(P.qr_hello_reply_mac(secret, nq, nc))
            if name == P.EXT_QR_COMMIT:
                nh, o = P.take(body, o)
                mac, _ = P.take(body, o)
                d = P.endpoint(conn.getsockname())
                nc = hello_nonces.pop(id(conn), None)
                if nc is None or not P.hmac.compare_digest(mac, P.qr_commit_mac(secret, nh, nc, d)):
                    print("qr: commit refused (proof)", flush=True)
                    return bytes([FAILURE])                 # no effect on the session
                if session:                                 # a second valid commit stops it
                    session["dead"] = True
                    return bytes([FAILURE])
                session["key"], session["blob"] = new_key()
                session["np"], session["nh"], session["d"] = os.urandom(32), nh, d
                session["st"] = P.endpoint(P.split_addr(a.stable)) if a.stable else d
                session["qr"] = True
                print("qr: commit", flush=True)
                return bytes([SUCCESS]) + P.s(session["blob"]) + P.s(session["np"]) + P.s(d) + P.s(session["st"]) + \
                    P.s(P.qr_phone_mac(secret, nh, nc, session["blob"], session["np"], d, session["st"]))
            nh, o = P.take(body, o)
            mac, _ = P.take(body, o)
            if not session.get("qr") or session.get("dead") or session.get("nh") != nh or \
                    not P.hmac.compare_digest(mac, P.qr_done_mac(secret, nh, session["blob"])):
                return bytes([FAILURE])
            keys[session["blob"]] = session["key"]
            session["done"] = True
            if a.pubkey_out:
                with open(a.pubkey_out, "w") as f:
                    f.write(line(session["blob"]))
            print("pairing: done (qr)", flush=True)
            return bytes([SUCCESS])
        if name == P.EXT_ATTEST:
            # Only after done, only for this session's key, like the app.
            if a.attest == "none" or not session.get("done") or session.get("dead"):
                return bytes([FAILURE])
            challenge = P.attest_challenge(session["np"], session["d"], session["st"])
            chain = F.build_chain(session["key"].public_key(), challenge, 0, 0)
            print("attest: software chain sent", flush=True)
            return bytes([SUCCESS]) + P.s(challenge) + b"".join(P.s(c) for c in chain)
        return bytes([FAILURE])

    def serve(c):
        c.settimeout(30)
        try:
            while True:
                n = struct.unpack(">I", recv_exactly(c, 4))[0]
                body = recv_exactly(c, n)
                if body[0] == REQUEST_IDENTITIES:
                    listed = [foreign_blob] if mode() == "foreign" else list(keys)
                    out = bytes([IDENTITIES_ANSWER]) + struct.pack(">I", len(listed)) + \
                        b"".join(s(k) + s(a.comment.encode()) for k in listed)
                    print("identities: %d" % len(listed), flush=True)
                elif body[0] == SIGN_REQUEST:
                    o = 1
                    kl = struct.unpack(">I", body[o:o + 4])[0]; o += 4
                    kb = body[o:o + kl]; o += kl
                    dl = struct.unpack(">I", body[o:o + 4])[0]; o += 4
                    data = body[o:o + dl]
                    m = mode()
                    if m == "signstall":
                        # Never answer, never close: held until the client gives up.
                        print("sign: stalled", flush=True)
                        time.sleep(600)
                        return
                    # Same policy as the app: one of our keys, a 32-byte challenge, and approval.
                    if m == "slow":
                        time.sleep(8)
                    if kb not in keys or len(data) != 32 or m not in ("approve", "nocontext", "slow"):
                        out = bytes([FAILURE])
                        print("sign: refused (mode=%s, %d bytes)" % (m, len(data)), flush=True)
                    else:
                        r, sv = utils.decode_dss_signature(keys[kb].sign(data, ec.ECDSA(hashes.SHA256())))
                        sig = s(b"ecdsa-sha2-nistp256") + s(mpint(r) + mpint(sv))
                        out = bytes([SIGN_RESPONSE]) + s(sig)
                        print("sign: approved", flush=True)
                elif body[0] == 27:
                    out = ext(body, c)
                else:
                    out = bytes([FAILURE])
                c.sendall(struct.pack(">I", len(out)) + out)
        except (EOFError, OSError):
            pass
        finally:
            c.close()

    def hold(c):
        # How long the other side waited is what a test of the probe's budget measures.
        t = time.monotonic()
        c.settimeout(600)
        try:
            while c.recv(4096):
                pass
        except OSError:
            pass
        print("stall: released after %.2f s" % (time.monotonic() - t), flush=True)
        c.close()

    while True:
        c, _ = srv.accept()
        if mode() == "stall":
            # Accept, never answer: the connection is simply left hanging.
            print("stall: holding a connection", flush=True)
            threading.Thread(target=hold, args=(c,), daemon=True).start()
            continue
        # One thread per connection: a stalled SIGN_REQUEST must not hold up the next sudo.
        threading.Thread(target=serve, args=(c,), daemon=True).start()

if __name__ == "__main__":
    main()
