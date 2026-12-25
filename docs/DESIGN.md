# SudoStamp — design (YAGNI)

**Goal:** approve a `sudo` password prompt on a Linux host by touching the fingerprint
sensor on an Android phone, over the LAN (or, for a computer you chose to accept that way, from
its one pinned tailnet address), with the fingerprint enforced by hardware (not by app code).

## The whole point: custom code count

| layer | who provides it | custom? |
|---|---|---|
| PAM integration on the host | `pam_rssh` (Rust, MIT, maintained) | **NO** |
| Signature verification | `pam_rssh` | **NO** |
| Pairing (setup only) | the app's ssh-agent extensions `pair-commit/reveal/done-v2@sudostamp` and `tools/pair.py`: numeric comparison with a commitment, so the computer learns the key the phone made for it and the address to keep. Never on the sudo path: pam_rssh never sends them | setup tooling |
| Key attestation (setup only) | `attest-v1@sudostamp` returns the Keystore's certificate chain for the key just made; `tools/attest.py` verifies it against Google's roots (embedded, pinned) with the system `openssl`. Never on the sudo path | setup tooling |
| Host installer | `tools/install.sh`: inserts one marked block into sudo's existing PAM stack (Arch, Debian, Fedora/RHEL, openSUSE; macOS/FreeBSD experimental). Runs at install time only, never at authentication | setup tooling |
| Reachability check | `tools/sudostamp-probe.sh`, run by `pam_exec` before pam_rssh: skips it unless the phone answers with this user's key within 4 s. Read-only; it can only make sudo fall to the password sooner | small, on the auth path |
| Fail-closed behaviour | `pam_rssh` (non-zero => PAM falls through) | **NO** |
| Transport | plain TCP: pam_rssh dials `host:port` itself (the `multisock` crate treats any address not starting with `/` as TCP) | **NO** |
| Crypto primitives | Android Keystore (ECDSA P-256, SHA256withECDSA) | **NO** |
| **The Android app** | this repo | **YES — and nothing else** |

No custom code **decides** anything on the privileged path. The app only ever *signs*;
verification happens in a third-party module that already existed and is tested. The two
`pam_exec` helpers in front of it can only *skip* a check (fall to the password sooner), never
grant one: their lines use `[success=ignore ignore=ignore default=1]`.

## Flow

```
sudo on the host
  |
  v
/etc/pam.d/sudo  ->  [probe: paused? phone answers with this user's key within 4 s? else skip]
                     auth sufficient pam_rssh.so ssh_agent_addr=<phone>:7777 auth_key_file=/etc/authorized_keys/${user}.keys cue
                     [hook: only reached when the phone path did not authenticate; tells the desktop]
  |
  v   (direct TCP, no bridge: pam_rssh connects to the phone itself)
Android app (listening on TCP 7777; serves only peers on the Wi-Fi/Ethernet subnet it was reached on,
             and a computer's tailnet address if you pinned it when pairing)
  |
  v   (minimal ssh-agent protocol: 2 message types, plus the pairing and context extensions)
Android app
  |  SSH2_AGENTC_SIGN_REQUEST  -> refuse unprompted unless: the key of a paired computer
  |                               AND exactly 32 bytes AND not rate-limited
  |  -> notification "Approve sudo on <computer>?", ringing until answered; a tap opens the prompt
  |     for THAT request; on a locked phone a full-screen launch shows that one request's screen
  |     (never a secret's) and waits for a tap on Approve, which asks for the screen lock first, then the fingerprint
  |  -> BiometricPrompt (CryptoObject over that computer's key) -> fingerprint
  |  -> Keystore signs INSIDE THE TEE
  v
SSH2_AGENT_SIGN_RESPONSE  ->  pam_rssh verifies -> exit 0 -> sudo granted
```

## LAN first, then the tailnet (optional, Linux only)

With `setup --tailnet` (or `--tailnet-phone` on `stage`, `test`, `apply`) the computer holds two
addresses for the phone: the LAN one and one on the user's tailnet. pam_rssh dials one address, so the
block has the probe and pam_rssh twice, wired so that **at most one of them ever asks the phone**:

```
auth [success=ignore ignore=ignore default=1]            probe first phone=<LAN> budget=1.5
auth [success=done new_authtok_reqd=done default=2]      pam_rssh <LAN>
auth [success=ignore ignore=ignore default=1]            probe phone=<tailnet> budget=2.5
auth sufficient                                          pam_rssh <tailnet>
auth [success=ignore ignore=ignore default=ignore]       probe after
```

| LAN | tailnet | what happens |
|---|---|---|
| approves | - | done; the tailnet address is not dialled |
| denies, or no answer in time | - | `default=2` jumps over the tailnet pair, to the password: one Deny is the answer |
| not there, silent, or without this user's key | approves / denies | asked there, once |
| not there | not there | the password, after at most 4 s of waiting |

- **Why `default=2`.** The LAN line is `sufficient` in everything but failure. Plain `sufficient`
  (`default=ignore`) would carry on to the tailnet probe, which succeeds, and the phone would ring
  again right after a Deny. `die` or `bad` would stop that but also fail the stack for good, so the
  password could not save it. A jump taken in `pam_authenticate` leaves the result undecided, like
  `ignore` (libpam, `_pam_dispatch_aux`); only in `pam_setcred` does it count as `ok`, and there pam_rssh
  always answers success. It must have two lines to jump over, or libpam fails the stack ("bad jump").
- **Budget.** The probes' waits are 1.5 s and 2.5 s: a phone on this LAN answers in milliseconds, a
  first packet through a tailnet may need a relay. The sum is the 4 s a dead phone has always cost
  (starting processes comes on top: a whole sudo with both addresses silent took 4.3 s in the e2e
  test, password included). pam_rssh's own
  timeouts are unchanged and apply only to a phone that passed its probe.
- **Which address.** Only inside 100.64.0.0/10 or fd7a:115c:a1e0::/48, where Tailscale binds an address
  to one node's key. The installer refuses anything else. `setup --tailnet` learns it through pairing
  (the phone reports its own, inside what the code covers); if the phone's Tailscale is off just then
  the result is LAN-only, with a warning. The phone reports its address whatever the person chose there,
  so setup then runs the probe's check on it, with the key just paired: a phone where Tailscale was not
  turned on for this computer does not answer, and the result is LAN-only too, saying so.
- **Not on macOS or FreeBSD.** OpenPAM cannot skip a line, so neither "not there" nor "already
  denied" could skip the second one. The installer refuses the option there.
- **Readers of the block** (`doctor`, `sudostamp ask --check`, the tray) take the first pam_rssh line as
  the LAN address and the second as the tailnet one, and call the phone ready if either answers.
- Without a tailnet address the block is what it was, byte for byte.

## The desktop's two side channels (1.6)

The optional desktop app (docs/DESKTOP.md) lives entirely outside the authentication path. Two
things on the host serve it, both inside the probe, and both can only make the probe *skip* the
phone:

- **Events.** The probe sends one datagram (`asking`, `skipped`) to
  `/run/user/<uid>/sudostamp/events.sock`, and a hook line after pam_rssh sends `not-approved`
  when the phone path did not authenticate. The hook's PAM control is
  `[success=ignore ignore=ignore default=ignore]`, so it cannot change the stack's result. One
  file, four modes (`sudostamp-probe`, `... first`, `... after`, `... check`), so the bundle and the packages
  carry the same single helper as before. The datagram carries the sudo's command line, which
  pam_rssh never gives the phone.
- **Pause.** The same probe reads `/run/user/<uid>/sudostamp/paused` before dialling the phone:
  empty is "until resumed", a future unix time is "until then". Paused, it exits 1, so sudo goes
  to the password and the phone sees nothing.

The directory belongs to the user, so both are made *as the user*. Under sudo, `pam_exec` already
runs the probe with the caller's real uid; from a root caller the probe drops first with `setpriv`.
Without `setpriv` (macOS, FreeBSD, which have no probe anyway) there are no events. Each helper is
killed at 250 ms (about 20 ms in practice) and every failure is ignored: the probe's exit status and its 4 s phone check are
exactly what they were. The 4 s check itself reports "offers none of the pinned keys" with its own
exit status (2) inside the script, only to choose the `skipped` reason.

`install.sh doctor --json` and `setup --json` are the same code as `doctor` and `setup` with another
presentation (a JSON object, JSON lines with the questions answered on stdin), so the app drives
the reviewed installer through `pkexec` and adds no privileged code of its own.

## Why this is a HARD gate

The Keystore key is created with:

```java
.setUserAuthenticationRequired(true)
.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
```

`setUserAuthenticationParameters(0, ...)` means **timeout = 0 = a fresh biometric
is required for EVERY use.** The TEE refuses to produce a signature without it.
Software — including this app, including malware on the phone — cannot bypass it.
That is the difference from the `termux-fingerprint` approach, where the prompt is
only a request the app makes.

## Threat model

| threat | outcome |
|---|---|
| Malware on the phone tries to sign | **fails** — TEE demands biometric |
| Attacker on the LAN that never paired sends a sign request | **refused unprompted** — its key is not one the phone made |
| A paired computer's key is asked for | the prompt names that computer (flagged until one of its requests is approved); nothing is signed without the user's finger |
| Attacker wants a signature over something else (SSH login, `SSHSIG`) | **refused unprompted** — only 32-byte pam_rssh challenges are ever signed |
| Replay of a captured signature | **fails** — pam_rssh sends fresh data per request |
| MITM relays one computer's challenge into another's request | the challenge only verifies with the issuing computer's key, and asking for that key names that computer on the prompt |
| User cancels / times out / no finger | **no signature** -> pam_rssh fails -> PAM falls through to the password prompt |
| App crashes or phone offline | same — fail-closed, password still works |
| Internet, a carrier's network, a hotel's Wi-Fi, even one that uses 100.64.0.0/10 | **refused unread** — not the phone's LAN subnet, and not a VPN network with a pinned peer |
| Another node on the same tailnet | **refused unread** — its address is not pinned; the range is never trusted |
| A pinned computer asks over the tailnet with another computer's key, or tries to pair | **refused unprompted** — a pin speaks only for the computers that pinned it, and pairing is LAN-only |
| A man in the middle of the pairing swaps a tailnet address | **caught** — both address sets are inside the pairing transcript: the codes differ, or the QR proof fails |
| The tailnet's coordination server (Tailscale Inc., or your own headscale), or whoever controls it | **residual:** it can give a pinned address to a node of its own and put prompts on the screen in the name of the computer pinned to it, with no warning about the address. It cannot sign: that still needs your finger, and a signature over its challenge is useless on your computer. Tailscale's Tailnet Lock reduces this to your own signed nodes (the server still assigns the addresses, and can move a pinned one to another of them); it is not available on headscale |
| Another VPN app on the phone, or Tailscale switched to another account (work, a friend's) | **residual:** Android does not say which app's VPN a network is, nor which tailnet, so a pin counts only on the tailnet address the phone itself had when that computer was paired. That stops the ordinary case: on another account the phone has another address, and a node there with the pinned one is refused unread. Left over: whoever knows both addresses of one pairing and can also give the phone its old one, which a VPN app can always do and whoever runs the other tailnet may be able to. At worst prompts, and that computer's public key; it cannot sign |
| A device on the phone's Wi-Fi sends packets with a pinned address as the source, to the phone's tailnet address | **residual:** the app sees addresses, not the interface a packet came in on, so whether this is dropped is up to Android. It need not be blind: Android sends its answer out on the network the connection came in on (`tcp_fwmark_accept`), so a malicious Wi-Fi gateway or an ARP spoofer could complete the connection, if it knows both the pinned address and the phone's own from that pairing; at worst it gets a prompt on the screen and that computer's public key |
| A pinned computer, or the phone, gets a new tailnet address | fails closed: password. Pair it again |
| Attacker edits the allowed-keys file | mitigated by root-owned `auth_key_file` (pam_rssh's documented fix) |

## Non-goals (deliberate YAGNI)

- No TLS on the socket — the signature is the security, not the channel. Adding TLS
  would be more custom code for no gain.
- Attestation is checked once, at pairing, and only for the key just made: never on the sudo path,
  and the phone serves it to nobody else (see *Pairing, version 2*). It proves the key is in the
  TEE or StrongBox; it is not what enforces the guarantee, the TEE is.
- One key per paired computer, and a list to remove them; no key rotation, no multi-phone,
  no accounts, no sync.
- No AndroidX and no third-party runtime dependencies — platform APIs only. (Gradle and AGP
  build it; JUnit is test-only and never ships.)
- Only two ssh-agent message types implemented for sudo (`REQUEST_IDENTITIES`,
  `SIGN_REQUEST`), plus the pairing extensions. Everything else replies with
  `SSH2_AGENT_FAILURE`.
- One client at a time: the listener serves connections serially, which is all pam_rssh needs.
  Each connection gets 30 s of non-approval time and 8 frames, so a stuck or hostile client
  cannot hold the listener (the clock counts time asleep: on a dozing phone a monotonic clock
  does not).

## Known limits (stated honestly)

- `INTERNET` is declared because any socket needs it, but only LAN peers and addresses you pinned
  are served: the listener drops, before reading, every client that is not inside the subnet of a
  Wi-Fi or Ethernet address the connection arrived on (so no mobile data and no tethering), unless
  it came over a VPN from the exact tailnet address you pinned for a computer when pairing it
  (*Tailnet addresses*, below). No other VPN peer is served.
- The phone must be reachable at a stable address for pam_rssh to dial it. Pairing hands the
  computer the phone's unique-local IPv6 address when the network has one (it survives DHCP
  changes); otherwise the IPv4 address, and a DHCP reservation is the simple answer.
- A foreground service is required for the listener to survive; Android may still
  kill it under extreme memory pressure. If that happens, `sudo` falls back to the
  password — degraded, never unsafe. It restarts on boot and on app update.
- While a request is pending (at most 60 s) the app holds a partial wake lock, so the
  timeout is real time on a dozing phone (the pam_rssh we build also times out, at 75 s, but a
  suspended phone would otherwise stall it that long). Idle, it holds none.
- The notification cannot say *which* command is being authorised: pam_rssh sends
  only opaque signing data. We show the computer (by its key) + address + time, which is all
  that is knowable.
- Upstream pam_rssh has no socket timeout. The probe bounds a dead or silent phone at 4 s (with a
  tailnet address the two probes share it, 1.5 s and 2.5 s), and
  the pam_rssh the installer builds has the timeouts of `tools/patches/pam_rssh-timeouts.patch`
  (connect 5 s, list 10 s, sign 75 s: it must exceed the app's 60 s `APPROVAL_TIMEOUT_MS`), so a
  peer that answers the probe and then stalls holds sudo for at most 75 s. That does not hold
  for a pam_rssh SudoStamp did not build (FreeBSD's port), and macOS and FreeBSD have no probe
  at all (OpenPAM cannot skip a line). The number is a coupling: change the app's approval window and
  the patch (and its pinned hash in `install.sh`) together.

## What a sudo is for (`context-v1@sudostamp`)

pam_rssh signs an opaque 32-byte challenge, so on its own the phone can say only which computer
is asking. The host probe (`tools/sudostamp-probe.sh`) already opens its own short connection to
the phone right before pam_rssh; on it, after `REQUEST_IDENTITIES`, and only for an agent's run
(sudo's argv is `sudo [-k] [--] /usr/local/sbin/sudostamp-run <sha256> <agent> -- <why>`), it
also sends one extension frame: type 27, the SSH string `context-v1@sudostamp`, then one SSH
string, that command line. An ordinary sudo's command line is never sent: it can hold a password,
and the connection is plain TCP to whatever holds the phone's address. The phone answers
`SSH2_AGENT_SUCCESS` when it stored it and `SSH2_AGENT_FAILURE` otherwise (an older phone answers
FAILURE from its pairing branch, and the host ignores that and reads at most a short answer).

- **Parsing** (`AgentProtocol.parseContext`): exactly one string and nothing after it, at most
  2048 bytes, strict UTF-8 (malformed is refused, not repaired). Controls, format characters
  (bidi, zero-width, tags), line and paragraph separators, surrogates, private use, unassigned
  code points and the blank-looking default-ignorables (fillers, variation selectors, the Braille
  blank) become `?`; spaces other than U+0020 become a plain space. So the text shown is what the
  bytes are. Trimmed and cut to 512 code points, ending in an ellipsis when cut.
- **Holding** (`ContextBox`, pure, in `Context.kt`): per client address, for 5 s, **single use**.
  The first description wins; the same text again changes nothing and does not extend the time; a
  **different** one while one is pending marks the address **conflicted**. At most 16 addresses,
  the oldest dropped first (a flood of addresses can only make a description go missing).
- **Using**: on the next `SIGN_REQUEST` from that address the service takes the description once,
  right after reading the frame, so a request that is refused unprompted consumes it too (and is
  stored without it). The approval screen shows it above "Request from", attributed to that
  address, a few lines at most and left to right; the notification never carries it (a locked
  screen, a watch or a notification listener could read it); the history keeps it with the hash.
  For a conflict the screen shows a red warning and no text. Only the installed runner's path is
  read as an agent's run (agent, reason, first 16 hex digits of the hash); anything else is shown
  as the command it is.
- **Advisory, always**: any program on that computer, or any device on the LAN, can send a
  description, and the screen says so under it. Nothing about whether a request is refused,
  rate-limited or approved depends on it.

## Secrets (`sudostamp input`, 2.0)

A program on a paired computer asks; the person types or fills the secret on the phone and approves
with a fingerprint; it goes, encrypted, to that one request. The phone stores nothing. This needs
the phone to know which computer asks, which sudo never did: pairing v3 gives each computer a host
key H that the pairing code covers. Storing secrets on the phone (`unseal`) was rejected for now:
it needs a vault, a backup story and an unlock policy, for a consumer that does not exist yet.
Everything else, with the alternatives rejected: [design/secrets.md](design/secrets.md).

## Pairing, version 2

Written up in `app/src/main/java/com/ritwick/sudostamp/Pairing.kt`; the computer's side is
`tools/pair.py`, and both carry the same test vectors. In short: the phone makes a key for the
computer and commits to it, its nonce, the address it was dialled on and the address to keep;
the computer reveals its nonce; both derive a 6-digit code the person types into the computer.
The computer refuses unless the phone was dialled on the address the computer dialled (a relay's
address is not), and pins the key and the address. The phone records the computer as *new* until
one of its requests is approved; a second pairing attempt while the screen is open cancels the
pairing, finished or not. Version 1 (one key for all computers, no address binding) is refused.

Attestation (1.5) rides on the same pairing without changing its messages or vectors. The key is
made with `setAttestationChallenge(H(tag, Np, D, S))` (the phone's nonce and the two addresses,
all known before the key exists), so the Keystore signs a chain that names this pairing. After
`pair-done` the computer sends `attest-v1@sudostamp`; the phone holds the chain only in the
session, and serves it only to the pairing's own address while the arming lasts. The computer
recomputes the challenge, verifies the chain to a pinned Google root, and compares the leaf's EC
point with the SSH key. Outcomes: attested (StrongBox or TEE), not checkable (warn and go on, or
refuse with `--require-attestation`), or a genuine chain that disagrees (refuse). The result is
kept in `/etc/authorized_keys/<user>.attestation`, beside the key file because pam_rssh reads
every line of that one, and shown by `install.sh status`. A phone that cannot attest, or an app
before 1.5, makes the key without a challenge and the computer says `NOT hardware-attested`.

## Tailnet addresses (pairing version 4)

A computer and a phone on one tailnet (Tailscale, headscale) can reach each other when the phone is
away. Trusting the VPN's range would let every other node, and any other VPN, put prompts on the
screen. So nothing is trusted but **one computer's own addresses, pinned when it was paired**.

**In the transcript.** The computer sends `Th`, its tailnet addresses, and the phone answers with
`Tp`, its own (from networks Android calls VPN). They cannot follow after `pair-done` as the
attestation does: a man in the middle could swap in its own. Each is at most one IPv4 address in
100.64.0.0/10 and one IPv6 address in fd7a:115c:a1e0::/48. One encoding (`Tailnet.encode`,
`pair.py tailnet_encode`): IPv4 first, each address's raw 4 or 16 bytes as an SSH string, nothing
for none; that whole is then one field, an SSH string like every other, of the message and the hash.

| | computer sends | phone answers | bound by |
|---|---|---|---|
| code | `pair-commit-v4`(label) | c = H(`sudostamp-pair-commit-v4`, K, Np, D, S, Tp) | the commitment |
| code | `pair-reveal-v4`(Nh, H, Th) | K, Np, D, S, Tp | code = H(`sudostamp-pair-code-v4`, K, Np, Nh, D, S, H, Th, Tp) |
| QR | `pair-qr-v4`(Nh, H, Th, macC) | K, Np, D, S, Tp, macP | macC (`sudostamp-qr-commit-v4`) over Nh, Nc, R, H, Th; macP (`sudostamp-qr-phone-v4`) over Nh, Nc, K, Np, D, S, Tp |

`H` is empty for a computer without a host key. The commit has its own version because the phone
must know, before it commits, that `Tp` belongs in the commitment. A message that is malformed (a
wrong length, an address outside the ranges, two of a family, IPv6 first, trailing bytes), or of
another version than its commit, ends the pairing. By QR code a message without a valid proof still
changes nothing, as before; one with a valid proof and bad contents ends it. `pair.py` never retries
with an older version: a phone that refuses version 4 is not paired. Versions 2 and 3 are unchanged.

**The person decides, on the phone.** *Also accept this computer over Tailscale* is off by default.
Turning it on asks for a fresh strong biometric. **This one is enforced by the app, not by the TEE:**
there is no key to use, so no CryptoObject, and code running inside the app could skip it. It guards
who may put up a prompt; what a prompt can do is still guarded by the hardware. It counts only for
the pairing it was asked in, and the addresses are kept only if it is on when the pairing finishes.
A QR pairing has no pause to ask in, so one that carries addresses waits for *Finish* on the phone
(and is thrown away without it). `Tp` is sent whatever the person chooses: it was committed to before
they could. The list of computers can turn it off without a fingerprint; only pairing again turns it on.
A phone that is on no tailnet while pairing (`Tp` empty) does not ask: no pin of that pairing could count.

**Who is served** (`Net.admit`, pure). The LAN rule is asked first and is unchanged. Otherwise all of
these must hold: the connection arrived on an address the phone holds on a VPN network; that address
is a tailnet one; the peer is, byte for byte, an address pinned for some computer; and in **that same
record** the arrival address is one the phone had when the pins were taken (`Host.tailnetOwn`, the `Tp`
of the transcript; `Host.pinnedAt`). A record without it has no pins. Such a connection
(`Reach`) is told only the keys of the computers that pinned it, by the same rule. A request with any other key is
refused unprompted and recorded (`NOT_PINNED_TAILNET`), and pairing messages are refused before the
pairing sees them. Secret requests follow the same rule, checked at the hello and again at the
request; the answer is sealed to that one request, so relays see only ciphertext. The approval screen says *Over Tailscale*. Away mode, the rate limits, the
60 s window and the signature are the same as on the LAN.

## Pairing by QR code (1.7, `qr-v1`)

Same file, same vectors in both test suites. The desktop app shows a QR code holding
`https://sudostamp.ritwickverma.dev/pair#1.<S>.<name>`: S is 16 random bytes, fresh for every
attempt and every two minutes. The phone's camera opens it as a verified app link (the site's
`assetlinks.json` names the release certificate), the person taps **Pair**, and S takes the place
of the person comparing codes:

- the computer finds the phone that scanned (`pair-qr-hello-v1` with `H(tag, S)` and its nonce Nq):
  the phone answers with a fresh nonce Nc for that one connection and `HMAC(S, tag, Nq, Nc)`, so
  a device that merely says SUCCESS is not taken for it,
- proves S, on the same connection, over Nc and the address it dialled (`pair-qr-v1`: Nh,
  `HMAC(S, tag, Nh, Nc, R)`); the phone checks that against where it was dialled, so a relay fails,
  and spends Nc. Anything without S is refused *without effect*, and so is a commit copied off the
  network and sent again on another connection (its Nc is not that connection's): nobody without S
  can cancel, spend or slow a pairing,
- the phone answers with K, Np, D, S and `HMAC(S, tag, Nh, Nc, K, Np, D, S)`; the computer checks it
  and D == R, then confirms with `HMAC(S, tag, Nh, K)` on the same connection. Attestation follows
  unchanged.

What it does not do: anyone who sees the code holds S as fully as the person. Someone watching
the screen (over a shoulder, a screen share) and on the same LAN with SudoStamp could have their
phone found first. Hence two minutes per code, a new one after every attempt, refusing when two
phones answer one code, the window naming the phone it found, and asking the person to check that
their own phone now says Paired (pairing again replaces the key). The typed code, which this attack
cannot beat, stays: "Pair with a 6-digit code instead".

The secret never appears on a command line (they are world-readable): the desktop app hands it to
`pair.py discover --qr-stdin` and to `pkexec install.sh setup --json --qr` on stdin, and the
installer keeps it in its private 0700 directory, deleted when it exits. In a browser (no app yet)
the link loads a static page that never receives S (it is after `#`), strips it from the address
bar, and offers "Open in SudoStamp" (an intent carrying it as `?k=`) and Google Play.

The site, `site/`, belongs to this repository alone: CI job `site` deploys it to its own Cloudflare
Pages project with a token that can deploy Pages and nothing else, from the homelab's address only.
