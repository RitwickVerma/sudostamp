# SudoStamp — status

**Approve `sudo` with the phone's fingerprint, LAN-only, with the fingerprint enforced by
hardware.** In daily use on one Arch Linux host with a Samsung Galaxy foldable (Android 17) since
2026-09. This file is the verification log: what was checked, how, and what it showed. Release
notes are in [CHANGELOG.md](../CHANGELOG.md).

## Unreleased — pairing v4 and the pinned tailnet peer (branch `feat/tailnet-pairing`)

Checked on the JVM and against fake phones only. **Not run on an emulator, a phone or a tailnet.**

| What | How | Result |
|---|---|---|
| shared vectors | commitment, code, macC, macP and the address encoding: `PairingV4Test`, `TailnetTest` and `test_pair.py` hold the same numbers | equal; v2, v3 and qr-v1 vectors unchanged |
| JVM suite | `testDebugUnitTest --rerun-tasks` | 315 tests, 0 failures, 0 errors, 0 skipped (272 before) |
| host | `test_pair.py`, `test_fuzz_pair.py` under pytest | 43 passed (35 before) |
| who is served | `NetTest`: pinned peer over a VPN; its neighbour; carrier NAT; a 100.64/10 Wi-Fi; another VPN; the LAN rule answer for answer | as designed |
| what it may do | `TailnetTest`: keys listed, other keys, pairing messages, secrets | as designed |
| stored record | `HostsTest`: round trips, records of every earlier version, damaged pins | old records have no pins and are written back unchanged |
| mutants | each guard broken once: 41 in the app (`Net.admit`, `Tailnet`, `Reach`, `Host`, the v4 hashes, the session), 18 in `pair.py` | all red. One was green first: nothing proved that a yes for one computer is forgotten before the next pairing; the test was added |
| after a security review | a pin counts only on the phone's own address from the same record (`HostsTest`, `TailnetTest`, `PairingV4Test`), and is an expected address only over the tailnet (`HostsTest`); 9 mutants in the app, 1 in `pair.py` | all red |
| build | `lintDebug`, `assembleDebug` | ok |
| secrets over a pinned peer (droppable: this commit and "secrets over a pinned tailnet peer") | `SecretGateTest`, `TailnetTest`; 3 mutants | same pin rule as sudo; all red; with it, 316 JVM tests, 0 failures |
| **Not yet verified:** the switch and its fingerprint prompt, *Finish* by QR code, *Turn off*, the *Over Tailscale* label, `AgentService`'s wiring | emulator (pending) | |
| **Not yet verified:** a sudo approved with the phone on mobile data; another tailnet node refused; Android's own view of the VPN network | a phone and a computer on one tailnet (pending) | |

## Unreleased — the phone over a tailnet, computer side (branch `feat/tailnet-host-path`)

Checked in a Debian 12 container with mock phones on two loopback addresses, and by unit tests. The app's
and `pair.py`'s side (pairing v4) is a separate branch; here a wrapper around `pair.py` plays its options.

| What | How | Result |
|---|---|---|
| host e2e, Debian 12 | `tools/test/e2e.sh`, real libpam and sudo | 334 passed, 0 failed |
| LAN approves | step 12k (a) | sudo runs; tailnet address never dialled |
| LAN denies, tailnet phone would approve | 12k (b) | no sudo without the password, password works; tailnet address never dialled |
| LAN dead (another key, silent, gone), tailnet approves | 12k (c) | sudo runs with no password, one request |
| both silent | 12k (d) | probes waited 1.50 s and 2.50 s; password works; whole sudo 4.3 s |
| no tailnet address | 12k (e); block text against 2.1.0's `install.sh`, 5 layouts | same results, byte-identical block |
| `setup --tailnet` | step 12l | both own addresses handed over, first phone address applied; none reported, or no answer there: LAN-only with a warning, also as JSON; missing tailscale, wrong ranges, a zone id, `--key`: exit 2 |
| mutants | 20 on the installer, probe and `ask`; 7 on the desktop; 10 in the container, among them the LAN line as plain `sufficient`, `default=1`, `die`, `ok` | all red |
| **Not yet verified:** the other six images; real pairing v4; a real tailnet with the phone on mobile data | CI; after both branches merge; owner | whether 2.5 s is enough for a first packet through a relay to a dozing phone |

## Unreleased — insistent approval alert (branch `feat/insistent-approval-alert`)

Checked on the JVM only (`ApprovalAlertTest`: channel ids, vibration, tone order, ring, quiet and
full-screen decisions, what a launch grants; each mutated once), `assembleDebug` and `lintDebug`.

| What | How | Result |
|---|---|---|
| **Not yet verified:** sound repeats, stops on the approval screen, full-screen over the keyguard, the permission flow | emulator API 34+ (pending) | whether the quiet channel ends an already-looping sound; a full-screen launch shows the screen without opening the prompt; *Lock screen* row and its settings page; upgrade deleting the old channel |

## 2026-11-24 — releases signed outside Gradle

`release.sh package` now builds the release **unsigned** before any key is decrypted, then signs
with `scripts/sign-apk.sh` (apksigner `--alignment-preserved`, scheme v2 only, as AGP wrote for
minSdk 30; jarsigner for the bundle). Gradle no longer has a signing config. First step of moving
releases to CI with the keys unlocked only by the owner (plan outside this repo).

| What | How | Result |
|---|---|---|
| apksigner after the build keeps the reproducibility proof | v2.0.0 built unsigned; signed by apksigner; `apksigcopier copy` of that signature onto the unsigned APK | identical bytes with `--alignment-preserved`; **differs without it** (so the flag is required) |
| same check on the old path | Gradle-signed APK, same transplant | identical (the proof was already sound) |
| `sign-apk.sh` guards | `tools/test/sign_roundtrip.sh` with a throwaway key; each guard mutated once | ok; dropping `--alignment-preserved`, the APK certificate check, or the already-signed check each turns it red |
| `package` end to end | scratch copy at v2.0.0 with a throwaway sops vault, certificate and installer key | release-check `--dist` ok, installer signatures verify, APK v2-signed, transplant reproduces, no `sudostamp-signing.*` left in tmpfs |
| **Not yet run:** `package` with the real vault | needs the owner (Edith) | the real keystore must open with its stored key password under apksigner (PKCS12 keeps one password) |

## 2026-11-23 — 2.0 secrets (`sudostamp input`), emulator done, real phone to do

Branch `feat/secret-input`. Checked on the JVM, against a fake phone, and on an emulator (API 34, PIN
and an enrolled virtual finger, real Keystore). **Not yet run on a real phone.**

| What | How | Result |
|---|---|---|
| HPKE (`Hpke.kt`) | RFC 9180 A.3.1 vectors; the phone's seal opened by pyca (`verify_secret_seal.py`), with a flipped bit refused | vectors match; opened (1024 bytes); flipped bit refused |
| shared vectors | T, info, answer message, pairing v3 code and QR MAC: Kotlin and Python hold the same numbers | equal |
| JVM suite | `./gradlew testDebugUnitTest` | 242 tests, 0 failures |
| host | `test_secret.py` 12, `test_secret_input.py` 12 (CLI against a fake phone on a socket), `test_pair.py`, `test_fuzz_pair.py`, `test_ask.py` | all OK; pyca 50.0.2, and `test_secret` + the seal check also under pyca 43.0.0 |
| mutants, phone | each guard removed once, the named test seen red: `SecretGate` second hello, nonce not spent, no-H allowed, limiter ignored, sigH unchecked; History keeps an unsent name, parses one, merges secret and sudo rows; `Approval` without its answer; answer size; pairing v3 code without H, QR v2 MAC without H, an invalid H refused quietly instead of ending the pairing, H recorded before done, H not validated on load; HPKE point check; pkR outside T; trailing bytes | all red, all compiled |
| mutants, host | `isatty` check, sigK check, exact answer framing, name and reason checks; `verify`, `phone_point` trailing bytes, `info` without the hash | all red |
| found and fixed | `input` read the pinned key from `<user>` instead of `<user>.keys`, and the test fixture shared the mistake | fixed in `38af1f4`; a test now ties the name to install.sh's PAM line |
| emulator: pairing v3 | `pair.py pair --host-key-pub` over adb forward, the code read off the screen | codes match, paired; again after Unpair with a new host key |
| emulator: approve | `sudostamp input restic --why "weekly backup"` (stdout a pipe), value typed on the phone, finger | rc 0; stdout is exactly the typed bytes (sha256 equal) |
| emulator: deny, ignore | tap Deny; or leave it | rc 77, stdout empty; timed out after 60 s, rc 77 |
| emulator: locked | request with the phone locked | the keyguard shows only "e2e asks for a secret · Tap to review", never the field; after the PIN, approved, rc 0 |
| emulator: screenshot | `adb exec-out screencap -p` on the secret screen, the home screen as control | 0 bytes; control 1,374,137 bytes |
| emulator: cooldown | a request right after two unanswered ones | refused without a prompt (`RATE_LIMITED`), rc 77 |
| emulator: history | Request history | Approved row names `restic` and the reason; Denied, Timed out, Refused rows keep no text |
| found and fixed | a new computer's first secret request warned "if you did not just run sudo there" | superseded: a computer never approved cannot ask for a secret at all (red team, below) |
| red team, host | the CLI as a process against a hostile fake phone and hostile redirections (12 attacks) | 4 holes (closed stdout, file, `2>&1`, reader gone), fixed; 12/12 refused; each guard red once under a mutant |
| red team, phone | independent read-only review | no critical/high; fixed: pending computers asking, shared/stale host key, same-name computers, field leaks, guessable request ids, history flush, truncated v3 reveal |
| found and fixed | No on the pairing confirm showed "A second device tried to pair"; a denied or timed-out secret row used sudo words ("No signature was sent") | own REJECTED state and "Not paired" screen; secret rows say nothing was sent (`6d84a26`); `HistoryScreenTest`, `PairingTest` red under 3 mutants; 251 JVM tests, 0 failures |
| found and fixed | hermes-security deep scan (3 independent passes + a validator, `master` `b34ae85`): any LAN device could prompt under a trusted computer's name with no warning, contrary to SECURITY.md; the other 2 candidates matched accepted risks; the dependency "critical" is build tooling only (the app has no runtime dependencies) | warning when the address is neither the pairing one nor the last approved one (`Hosts.expectedFrom`); `HostsTest`/`ApprovalTest` red under 4 mutants; SECURITY.md corrected; 255 JVM tests, 0 failures |
| emulator: other address | pair over adb forward (127.0.0.1), approve once; then a sign request for that key from 10.0.2.16 (inside the emulator), then again from 127.0.0.1 | first: "First request" warning, signed; from 10.0.2.16: "has asked from 127.0.0.1 before" warning on screen and "unusual address" in the notification, denied, FAILURE; from 127.0.0.1 again: no warning |
| found and fixed | after No, `pair.py` waited out its 120 s for a yes that could not come | it stops as soon as the phone refuses the open pairing's attestation; `test_no_on_the_phone_stops_the_wait` red under the mutant, green after |

Still to do before a release: one release-signed run on a real phone, with Autofill from a password
manager, non-ASCII typed on its keyboard (`adb input text` cannot type it), and a `screencap` of the
secret screen.

## 2026-11-12 — 1.5.0: ten upgrades

Built in four parallel branches and integrated by hand; each feature was checked where it runs.

| What | How | Result |
|---|---|---|
| stall-proof pam_rssh | e2e: a mock phone answers the probe, then never signs | password after 76 s; with the patch disabled the same test hangs past 150 s (the test can fail) |
| doctor, uninstall | e2e, Arch, Debian 13, Fedora 45, writable source like CI | 109 passed, 0 failed (Arch, after the rebase on attestation) |
| attestation | emulator API 34, real Keystore, `pair.py` over adb forward | "Key NOT hardware-attested" (software root, as expected); attest-v1 answered while the pairing screen was open, refused after |
| attestation chains | `test_attest.py`, real chains from five phones | TEE/StrongBox under the 2016, 2019 and 2026 roots; tampered, reordered, wrong-key and wrong-challenge chains refused |
| lock-screen approval | emulator: lock, request, tap the notification on the keyguard, finger | approval over the keyguard, SIGNED in 14.9 s, back to the lock screen; Back and a launch while locked draw nothing |
| history, Away, tile | emulator | approved, denied, timed out and refused entries; tile Listening/Away; port refused while away; Away survives a restart; timer resumes |
| fuzzing | JVM 2,000,000 iterations per property; Python 2,000,000 | 35.3 M + 7.3 M cases; found a non-canonical DER acceptance (fixed) and a discovery crash on a truncated mDNS record (fixed) |

## 2026-10-23 — security audit and 1.4.0 (protocol 2)

Four independent AI-run reviews (app, host installer + PAM, release chain, protocol), every
high/medium finding re-checked against the code before fixing. Fixes and their tests are listed in
CHANGELOG.md 1.4.0. No human security review yet (SECURITY.md, "Review status").

| check | evidence |
|---|---|
| JVM unit tests | 67 pass (new: Hosts, Limiter, pairing v2 vectors shared with Python, subnet rule, overflow) |
| Python tests (`test_pair.py`) | 10 pass; same pairing vectors as `PairingTest.kt` |
| host e2e, all 7 images | Arch, Debian 12/13, Ubuntu 24.04, Fedora 44, Rocky 9: 53/53; openSUSE: 52/52. New negative checks: transparent relay during pairing refused; stalling phone → password within seconds (was: hang); foreign key → password, phone never asked; no phone → password; `--phone` with a hidden PAM line refused; gate flags vs real libpam (1.4 refuses, 1.3 authenticated); rollback refuses a BEGIN without END |
| `--phone` validation | newline payload, host names, port 0/65536/07777, zone ids, bad IPv4 all refused; IPv4 and bracketed IPv6 accepted |
| debug app on the Android 17 emulator, single-file installer in a Debian 13 container | pairing v2 via the real app (code read off the screen) → test approval → block applied, backup in `/var/lib/sudostamp/backups`; real sudo approved via notification tap (prompt opened for that request only); second sudo 0.2 s after an approval refused unprompted; sign request for an unknown key → FAILURE in 0.00 s, no notification; Deny in the notification; relay pairing refused against the real app ("reached at 127.0.0.1:7777, talking to 127.0.0.1:7790"); attacker finishing pairing first cancelled when the second computer arrived, its key deleted |
| upgrade 1.3.0 → 1.4 (debug builds) | the 1.3 key becomes "Computers paired before version 1.4"; a sudo pinned to it still works, with the legacy warning |
| installer signature command | verifies and runs in bash and fish; a modified installer fails verification and does not run |
| installer key | ed25519, generated in tmpfs, stored only SOPS-encrypted (homelab-infra MR 5); decrypts with the release age key to exactly `keys/allowed_signers` |

Seen once on the emulator while taking screenshots: a request queued behind another that was then
denied ended with "Broken pipe" on the phone's reply (the client had gone). Failed closed; password
fallback worked.

## 2026-10-22 — release 1.3.0 prepared (first public release)

Release tooling modelled on the maintainer's other app (ShutUp!): `scripts/release.sh prepare|package`,
`scripts/release-check.sh`, `scripts/check-listing.sh`, owner-only `scripts/setup-ci-secrets.sh`, a tag
pipeline whose signing job is manual, gitleaks over the full history, a pre-commit hook.

| check | evidence |
|---|---|
| signing key | RSA-4096 `CN=SudoStamp, O=Ritwick Verma`, cert SHA-256 `7B:CB:0B:51…4D:06:57`, generated in tmpfs, stored only SOPS-encrypted; its own age key opens it, Edith's ShutUp key is refused |
| `release.sh package 1.3.0` (real vault) | release-check ok → decrypted to tmpfs → R8 APK signed (v2, RSA 4096) → certificate equals the pin → not debuggable → dist/ + SHA256SUMS; tmpfs empty afterwards, tree clean |
| pin rejects other keys | same run with a throwaway vault and key → refused: "signed with 2C:16:…, not the release key" |
| `release-check` | refuses an undated changelog; accepts the dated 1.3.0 tree |
| gitleaks, full history | 11 commits, no leaks |
| signed release APK on an emulator (Android 16) | Get started → key in TEE, listening, discoverable; the single-file `sudostamp-setup.sh` from dist/ in a fresh Debian 13 container paired with the code read off the screen, setup test approved, one PAM block, nothing left in /tmp; re-running setup replaced the block |
| real `sudo` through the release build | approve via notification tap + fingerprint 7 of 8 (app closes itself, leaves recents); Deny from the notification → FAILURE, password fallback works; listener back after `adb install -r` |

**Open:** one of eight approvals on the emulator failed with the TCP connection broken while the request
was pending (`pam_rssh`: "Broken pipe"); not reproduced in seven more attempts, including the same
first-sudo-after-pairing sequence. It resembles an earlier one-off emulator connection drop and has not
been seen on the real phone, but it is not explained.

## 2026-10-14 — polish pass (app 1.2.2)

Re-read every file and walked every state on a throwaway emulator (Android 16), with screenshots.

| found | how | now |
|---|---|---|
| "Create key" with no fingerprint enrolled failed with an exception toast | read | onboarding offers enrollment (opens the system's lock-then-enroll flow, verified) or says the phone lacks a strong sensor; it flips to "Create key" by itself on return (verified) |
| the setup screen's DND **Allow** opened Settings and it closed at once | tapped it | the approval channel did not exist until the first request; both channels are now created at start (`dumpsys`: both present on a fresh install), and Allow lands on the channel page |
| DND said Ready while still silencing | the system intercepted a request (`mIntercept=true`) with the override on | that DND was total silence, which no app passes; now detected and named. In priority mode with the override on: `mIntercept=false`, the heads-up appeared |
| notification body cut off ("touch the sens…") | screenshot | "From <host> · tap to approve" |
| same bell icon for notifications and DND | screenshot | DND has its own glyph |

Full run through priority DND on the emulator: pop-up, tap from the shade, fingerprint →
`simulate_pam_rssh.py` **18/18**. Timeout measured at 60.0 s (`identities requested` 27:36.691 →
`denied` 28:36.697). 4 gates, lint clean. Phone: `versionName=1.2.2`, probe 11/11, key exact; it is
in priority DND with the override off (`mBypassDnd=false`), so the screen now shows the warning.

## 2026-10-14 — first real sudo on 1.2, and a silent approval (app 1.2.1)

`sudo -k && sudo true` on the host: the host's own reader timed out (~15 s), then the phone
signed — `signed via biometric`, sudo exit 0 after 29 s. But the approval made no pop-up. The
phone's log showed why: Do Not Disturb was on (`zen_mode=1`), `isIntercepted` for the approval
notification, which was also auto-grouped under the listener notice. The channel itself was
correct (importance HIGH). 1.2.1 gives each notification its own group and flags DND on the setup
screen with a link to the channel's override switch. Installed on the phone (`versionName=1.2.1`,
listener up); the DND state itself is the user's setting and was left alone.

## 2026-10-14 — interface redesign (app 1.2)

Onboarding, setup checklist, approval with countdown, drawn results — see CHANGELOG. Verified on a
Pixel 7 emulator (Android 16, PIN + enrolled virtual fingerprint), every screen screenshotted:

| check | evidence |
|---|---|
| full approval through the new UI | `simulate_pam_rssh.py` over `adb forward` → **18/18 PASSED**, twice; `signed via biometric` → `approved: closing the app` 750 ms later |
| Deny button | `denied` in the log, the probe got FAILURE, "Denied" result shown |
| states | onboarding, Ready, Notifications off (revoked + user-fixed), landscape (column capped, scrolls) |
| found by looking | the result mark painted black (a shadowed `color` in `Paint().apply`), and button icons pinned to the edge; both fixed and re-shot |
| on the real phone | `adb install -r` → `versionName=1.2`, listener restarted on update, `reuse_connection_test.py` 11/11, pinned key byte-exact |

`tools/verify.sh` all 4 gates; lint no errors. Not exercised: the first-host warning on the phone
itself and the boot restart (emulator showed the warning path's opposite — a known host — only).

## State after the security review (2026-10-14, app 1.1)

| layer | evidence |
|---|---|
| JVM unit tests | 31 tests (ApprovalTest 6, NetTest 2, AgentProtocolTest 15, SshSigTest 8), 0 failures |
| independent signature check | `tools/verify_ssh_sig.py`: ssh-keygen parses the key blob, `cryptography` verifies the signature, tamper and wrong-message rejected |
| build | `lintDebug` no errors; `assembleDebug` OK; `apksigner` VERIFIED; `tools/verify.sh` all 4 gates PASS |
| CI hygiene job | run in its real image (`debian:stable-slim`, podman): secret scan clean, shellcheck clean, tools compile |
| installed over the live app | `adb install -r` → `Success`, `versionName=1.1`, Keystore key kept (pinned key still byte-exact with the phone's) |
| restarts itself after an update | without opening the app: `listener started on android.intent.action.MY_PACKAGE_REPLACED` → `listening on 7777`, service `isForeground=true` |
| hardening on the device | `tools/reuse_connection_test.py --slow` → 12/12: wrong key, 64-byte payload and `SSHSIG` payload all refused **without a prompt**; 9th frame on one connection cut off; a slow-drip client cut off after 35 s (30 s budget + one 5 s drip) on a dozing phone |
| generated PAM stack | `tools/install.sh`'s stack is line-for-line identical to the one in production |

**Not yet re-verified with a finger on 1.1:** the approval itself (`tools/simulate_pam_rssh.py`,
18 checks), the new first-host warning, Deny from the notification, the key-invalidated screen and
the boot restart. They need a human at the phone; the protocol and signing code they exercise is
unchanged from 1.0, which passed 18/18.

## 2026-10-14 — security review, hardening, and public release preparation

A full review of the app, the host tooling and the repo, ahead of making it public.

**Real defects fixed**

1. **A late fingerprint was reported as an approval.** The listener gave up after 60 s while the
   biometric prompt stayed up; a touch after that flashed "Approved" and closed the app although
   the agent had already answered FAILURE. Worse, the stale prompt held the "prompting" flag, so the
   *next* sudo was never prompted at all. Now each request resolves exactly once (`Approval`, a
   single `CompletableFuture`), the UI says "Approved" only if its signature was the one delivered,
   and a prompt whose request is gone is cancelled.
2. **The 60 s timeout was not 60 s on a sleeping phone.** Java timeouts run on a clock that stops
   while the CPU is suspended, and pam_rssh sets no timeout of its own — so with the screen off, a
   sudo could hang until something woke the phone. A partial wake lock is now held while (and only
   while) a request is pending.
3. **The agent would sign anything for anyone on the LAN who got a touch.** It now signs only
   pam_rssh's 32-byte challenge, refusing SSH-login and `SSHSIG`-shaped payloads unprompted, and it
   serves only private-range peers (mobile data can carry a public address).
4. **A slow-drip client could hold the single listener indefinitely** (soTimeout restarts on every
   byte). Connections now get a 30 s budget of non-approval time and 8 frames. The first version of
   that budget used `System.nanoTime`, and the device showed it holding past 45 s on a dozing phone —
   it counts awake time only. It now uses `elapsedRealtimeNanos`.
5. **A key invalidated by a new fingerprint enrollment looked healthy** ("listening") while every
   sudo failed. The setup screen now detects it and offers a reset.
6. **"listening" was shown whenever a key existed**, whether or not the socket was bound; a bind
   failure stopped the service silently. The screen now shows the listener's real state, and binding
   retries.
7. **The listener did not come back after a reboot or an app update** until the app was opened.
   A boot/update receiver restarts it (verified on the device for updates).
8. **`install.sh apply` wrote `/etc/pam.d/sudo` in place** — an interrupted write would leave a
   truncated file. It now writes beside it and renames atomically (rollback too).
9. **`install.sh stage` pinned whatever key answered at the phone's address** (trust on first use
   over plain TCP). It now shows the fingerprint and pins only after it is confirmed against the
   phone screen.
10. **The app's icons were derived from downloaded stock images** of unclear licence. Replaced with
    Google's Material Symbols fingerprint (Apache-2.0), as vector drawables; the stock images are
    gone from the tree.

**Hardening and hygiene:** first-host warning on the approval screen; Deny action on the
notification; overlays hidden over the app (Android 12+); `taskAffinity=""`; strict DER parsing
(every length must account for every byte); no per-frame allocation in the animated mark; Wi-Fi
address preferred over a cellular one; the PAM gate also recognises OpenSSH 9.8+'s `sshd-session`;
Gradle distribution and CI's cmdline-tools pinned by SHA-256; host tooling made generic
(`SUDOSTAMP_PHONE`, the invoking user) and limited to the PAM layout it was tested on; `verify.sh`
runnable from any checkout; MIT licence, SECURITY.md, NOTICE, CONTRIBUTING.md, CHANGELOG.md.

## 2026-09-15 — the app closes itself after an approval

An approval used to flash "Approved ✓" and then drop back to the setup screen, parking the phone
on a screen nobody asked for. The flash (750 ms — a window that vanishes the instant the sensor
matches reads as a crash) is now followed by `finishAndRemoveTask()`, which also keeps the screen
out of recents. The listener lives in the foreground service and is untouched: verified after the
close with `dumpsys` (`isForeground=true`) and a fresh TCP connect, and by a second full approval
60 s later (18/18 again).

## 2026-09-15 — CI

GitLab CI: unit tests followed by `tools/verify_ssh_sig.py` in the same job (structure tests can
pass on bytes no SSH implementation accepts; the external check rules that out), lint, and a debug
APK. The SDK comes from pinned Google cmdline-tools, cached, so CI never depends on a local path.
The whole pipeline was dry-run in the real CI image before the first push.

## 2026-09-14 — review fixes

Seven defects from reading the whole repo, one fatal on older devices:

1. **`minSdk` was 28 but the hard gate is API 30.** `setUserAuthenticationParameters(0,
   AUTH_BIOMETRIC_STRONG)` arrived in Android 11; key creation would have thrown
   `NoSuchMethodError`. Lint caught it.
2. Key creation did not start the listener.
3. Request-handling errors closed the socket with no reply; now a proper `SSH2_AGENT_FAILURE`.
4. A 120 s idle timeout let silent connections squat the single worker; now 30 s.
5. `authenticate()` can throw (no biometrics enrolled) and stalled the request; now denies.
6. The prompt could be raised from a non-resumed activity and fail instantly; now gated.
7. A stale "notifications off" warning after toggling the permission in Settings.

Also: no backup or device transfer of anything (`dataExtractionRules`), `usesCleartextTraffic`
removed (meaningless for raw sockets), and the framing layer got its first tests.

## 2026-09-14 — three bugs that broke every authentication

The app "worked" in an earlier session only because the test differed from real use. Found by
replaying pam_rssh's exact code path against the phone and reading its source.

1. **One frame per connection.** pam_rssh keeps one connection open and sends
   `REQUEST_IDENTITIES` *then* `SIGN_REQUEST` over it. The agent answered one frame and hung up, so
   every sign request hit a dead socket — no error, no log line. An end-to-end test that opened a
   new connection per request passed against the broken server.
2. **`POST_NOTIFICATIONS` never requested at runtime** (Android 13+). The only symptom was
   `Suppressing notification … by user request` in logcat. The notification *is* the prompt, so the
   entire approval path was dead.
3. **A request arriving while the app was already visible** got no `onResume`, so nothing prompted.

And two found only on hardware: the approval notification shared a channel created at
`IMPORTANCE_LOW` (Android freezes a channel's importance at creation), and the listener only
started on a button tap.

**Confirmed correct, do not "fix":** the signature encoding — SSH's form is
`string(algo) + string(string(mpint r) + string(mpint s))`, 70–74 bytes, not a raw 64; and no
`socat` is needed — pam_rssh dials TCP directly.

## Battery

One thread blocked in `accept()` when idle: no polling, no alarms, no jobs, no wake locks (one is
held only while a request is pending, ≤60 s). Audited on the device: the app does not appear in
`dumpsys cpuinfo` at idle. Requests are answered instantly even in forced Doze; the setup screen
offers the battery-optimization exemption for OEM builds that freeze foreground services.
