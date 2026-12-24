# AGENTS.md

Operating guide for anyone (human or agent) changing this repo. Start with
[README.md](README.md) for what it is, [docs/DESIGN.md](docs/DESIGN.md) for why it is shaped
this way, [SECURITY.md](SECURITY.md) for the threat model.

## Run

Android app (Kotlin, `:app`). Toolchain: JDK 17, an Android SDK with platform 36 and build-tools
36.0.0 (`ANDROID_HOME`, or `sdk.dir` in the gitignored `local.properties`), Gradle 9.3.1 via the
wrapper, AGP 9.0.0.

```sh
./gradlew assembleDebug                                   # app/build/outputs/apk/debug/app-debug.apk
adb install -r app/build/outputs/apk/debug/app-debug.apk  # -r keeps the Keystore key; NEVER uninstall
tools/verify.sh                                           # four gates; needs JAVA_HOME
```

- No SDK: `ANDROID_HOME=<dir> bash scripts/ci-setup-sdk.sh` installs the pinned one (CI does this).
- If `~/.gradle/gradle.properties` sets a stale `org.gradle.java.home`, pass
  `-Dorg.gradle.java.home=$JAVA_HOME` (verify.sh does).
- Releases: `scripts/release.sh prepare X.Y.Z` (release branch + MR), `package X.Y.Z` (signed build
  into dist/, dry run) and `publish X.Y.Z` (package + upload + GitLab Release). docs/RELEASING.md.
  `ship X.Y.Z` after the release MR is merged: tag, publish, AUR (`scripts/publish-aur.sh`), Play
  (`tools/play_publish.py`), then `scripts/check-channels.sh`. **Merging is the owner's action.**
  CI never signs and never holds a key; the keys are never decrypted outside tmpfs, and never while
  Gradle runs: `package` builds unsigned first, then `scripts/sign-apk.sh` signs (no signing config
  in Gradle, on purpose; CI `android` tests sign-apk.sh with a throwaway key).
- Host side: `tools/install.sh {setup|stage|test|apply|rollback|status|doctor|uninstall}` (`doctor --json`
  and `setup --json` are for the desktop app, docs/DESKTOP.md), configured by
  `--phone <ip>:7777` (or `SUDOSTAMP_PHONE`), run with plain `sudo`, never `sudo -E`. **Never run `apply` or `rollback` unless asked**:
  they replace `/etc/pam.d/sudo`. `stage` and `test` leave it alone.
- Desktop app (Rust, `desktop/`, toolchain pinned in `desktop/rust-toolchain.toml`):
  `cargo build --release --locked`; `target/release/sudostamp-desktop` (tray) or `... window`.
  `SUDOSTAMP_INSTALLER=<path>`, `SUDOSTAMP_PAIR` and `SUDOSTAMP_PKEXEC` (a checkout's or a fake
  installer, pair.py, pkexec) work only in a build with `--features test-hooks`; a normal build runs
  `/usr/bin/sudostamp` and a root-owned pair.py with `/usr/bin/python3`, nothing else. Never install or autostart it on a machine you were not asked to.

## Test

```sh
./gradlew testDebugUnitTest                          # 97 JVM tests (incl. fuzz), no emulator, no mocks
python3 tools/verify_ssh_sig.py app/build/sshcheck   # AFTER the unit tests
./gradlew lintDebug
python3 tools/check-secrets.py --all
shellcheck -S warning tools/*.sh scripts/*.sh tools/test/*.sh
python3 -I tools/test/test_pair.py && python3 -I tools/test/test_fuzz_pair.py   # CI hygiene
python3 -I tools/test/test_install_tailnet.py        # the two-address PAM block, as text (e2e runs it for real)
python3 -I tools/test/test_secret.py && python3 -I tools/test/test_secret_input.py  # need python3-cryptography
python3 -I tools/verify_secret_seal.py app/build/secretcheck   # AFTER the unit tests: phone's HPKE opened by pyca
SUDOSTAMP_ONLINE=1 python3 -I tools/test/test_sbom.py                          # online: pam_rssh Cargo.lock pin
cd desktop && cargo fmt --check && cargo clippy --all-targets --locked -- -D warnings \
  && cargo test --locked && cargo deny check                                   # CI job `desktop`
```

- Fuzz tests (`*FuzzTest`, `SshSigStrictDerTest` on the JVM; `test_fuzz_pair.py`) are seeded and run 20 000
  cases per property in seconds. A long run: `./gradlew testDebugUnitTest --tests '*FuzzTest' --rerun-tasks
  -Dsudostamp.fuzz.iterations=2000000` (app/build.gradle.kts forwards `-D...fuzz.iterations`/`.seed` to the test JVM;
  Gradle's own `-D` does not reach it) and `SUDOSTAMP_FUZZ_ITERATIONS=2000000 python3 -I tools/test/test_fuzz_pair.py`.
  A failure prints its seed: replay with `-Dsudostamp.fuzz.seed=N` / `SUDOSTAMP_FUZZ_SEED=N`. A new parser of
  network bytes gets a property test beside it, against a reference written without its code.
- `release.sh package` also writes the SBOMs (`scripts/sbom.py`); `scripts/release-check.sh X.Y.Z --dist` checks dist/.
  Bumping pam_rssh's commit in `tools/install.sh` means updating `PAM_RSSH_CARGO_LOCK_SHA256` in `scripts/sbom.py`.

- `SshSigTest` writes `test.pub`/`msg.bin`/`sig.bin` to `app/build/sshcheck`;
  `verify_ssh_sig.py` checks them with ssh-keygen and `cryptography`, i.e. with code that is not
  this project's. Wire-format changes need both.
- UI without a phone: an emulator with a PIN and an enrolled fingerprint (`adb emu finger touch 1`)
  runs the full approval; `adb forward tcp:17777 tcp:7777` and
  `SUDOSTAMP_PHONE=127.0.0.1:17777 SUDOSTAMP_KEYFILE=<key line file> tools/simulate_pam_rssh.py`.
- On a device, no finger: `SUDOSTAMP_PHONE=<ip>:7777 python3 tools/reuse_connection_test.py --slow`
  (framing, refusals that must not prompt, frame cap, connection budget). With one approval:
  `tools/simulate_pam_rssh.py` (pam_rssh's exact sequence, 18 checks; reads the pinned key from
  `/etc/authorized_keys/$USER.keys`).
- `MainActivity`, `AgentService`, `Keys`, `StartReceiver` have no automated coverage (Keystore and
  biometrics need hardware). Pure logic lives in `Approval`, `AgentProtocol`, `SshSig`, `Net` so it
  can be tested on the JVM; keep it that way.

## Source map

| Path (`app/src/main/java/com/ritwick/sudostamp/`) | Responsibility |
|---|---|
| `AgentProtocol.kt` | ssh-agent framing; only REQUEST_IDENTITIES and SIGN_REQUEST (+ pairing extensions); `refusal()` = sign policy (a paired computer's key, exactly 32 bytes) |
| `AgentService.kt` | Foreground service: serial TCP listener on 7777, peers on the Wi-Fi/Ethernet subnet or a pinned tailnet address only, per-connection budget, key lookup per computer, `Limiter`, parks one `Approval`, wake lock while pending, notifications tied to one request |
| `Context.kt` | What a computer says its next sudo is for (`context-v1@sudostamp`): `ContextBox` (per client, 5 s, single use, conflict if two texts differ), `parseRun` (the host tool's script-run command line). Advisory: never decides anything. Parsing is `AgentProtocol.parseContext` |
| `Approval.kt` | One pending request (with its computer); resolves exactly once (approve/deny/timeout); a secret request is approved only with its sealed answer |
| `Hpke.kt` | RFC 9180 base-mode seal (DHKEM P-256, HKDF-SHA256, AES-128-GCM) from platform primitives; seal only |
| `SecretProtocol.kt`, `SecretGate.kt` | `sudostamp input` (docs/design/secrets.md): parsing, transcript T, the sealed answer; `SecretGate` = one connection's rules (one hello, one request, nonce spent, H's signature) |
| `Hosts.kt` | Paired computers, one Keystore key each; pending until first approved; reconciled with the Keystore |
| `Keys.kt` | Keystore EC P-256 keys (one per computer), fresh strong biometric per use, secure-hardware check, invalidation detection |
| `Limiter.kt` | When a paired computer's request is refused unprompted: 3 s after an approval, per-computer cooldown, global cap |
| `SshSig.kt` | SSH key blob, authorized_keys line, DER -> SSH signature blob; no crypto |
| `MainActivity.kt` | Setup screen + approval flow; `sync()` is the single place that reconciles UI and prompt with the service |
| `QrLink.kt` | The pairing QR code's link (`https://sudostamp.ritwickverma.dev/pair#1.<S>.<name>`, or `?k=` from the site's intent button): parsed exactly or not at all |
| `Pairing.kt`, `PairingSession.kt` | Pairing protocol v2 and `qr-v1` (the QR secret replaces the code; refused without effect when unproven; the modes never mix) (commitment over key, nonce and addresses + 6-digit code) and the phone's one-attempt-per-tap state machine; a second commit cancels, even after done. Also `attest-v1@sudostamp` (the new key's attestation chain, only after done, only while open) and `attestChallenge` |
| `StartReceiver.kt` | Restarts the listener on boot and app update |
| `Ui.kt` | The design system: colours, type, cards, pills, buttons, checklist rows, the width-capped column |
| `FingerprintView.kt`, `ResultMark.kt` | The animated mark (radar, or countdown ring on approval); the drawn check/cross result |
| `Tailnet.kt` | Tailnet addresses: the ranges, the one encoding (pairing v4, `Host`), `Reach` (what a connection from a pinned tailnet peer may do) |
| `Net.kt` | Address helpers, `allowedPeer` (subnet of the arrival address), `admit` (that, or an exact address pinned at pairing arriving over a VPN), endpoint encoding, stable address |

UI text lives in `res/values/strings.xml`. Screenshots: the BiometricPrompt is a secure window, so
`screencap` shows it black -- that is not a rendering bug.

`scripts/` also holds `sbom.py` (CycloneDX SBOMs, stdlib), `verify-reproducible.sh` (rebuild a tag, compare with the
published APK) and `run-ci-job.sh` (play a manual CI job and wait: `ship` uses it for `reproducible`).

`tools/`: `install.sh` (host installer, every platform; `setup` is the one-command path; `doctor` is read-only, `uninstall` removes only what it installed), `patches/pam_rssh-timeouts.patch` (applied to the pinned pam_rssh checkout, hash pinned in `install.sh`), `pair.py` (pairing + mDNS discovery, used by install.sh), `pam_check.py` (authenticates one PAM
service via libpam; replaces pamtester), `sudostamp-is-local.sh` (PAM gate: exit 1 under
sshd/sshd-session/mosh-server), `sudostamp-probe.sh` (PAM check before pam_rssh: the phone must
answer with this user's key within 4 s, else skip; also the pause flag and the datagrams for the
desktop app, and with the word `after` the hook line after pam_rssh, with `check` the bare check
for `doctor`; docs/DESKTOP.md), device probes, `verify.sh`, `verify_ssh_sig.py`,
`check-secrets.py`, `secret.py` (`sudostamp input` and the host key `keygen`; needs pyca; docs/design/secrets.md), `ask.py` (`sudostamp ask`: an agent's one way to root, runs as the user; docs/AGENTS-SUDO.md), `sudostamp-run.sh` (root: runs exactly the script whose hash sudo's command line names, from stdin). `attest.py` (verifies the attestation chain pair.py gets from the phone: embedded Google roots pinned by SHA-256, signatures through the system `openssl`; stdlib only). `tools/test/`: `test_attest.py` + `attest/` (REAL hardware chains published by Google, with provenance) + `attest_fixture.py` (throwaway-root chains, tests only), `mock_agent.py` (software-key stand-in for the phone,
loopback only, tests only), `event_sink.py` (the desktop app's datagram socket, a root socket, a full
one), `check_event.py` / `check_doctor_json.py` (the schemas of docs/DESKTOP.md), `drive_setup.py`
(drives `setup --json` like the app does) and `e2e.sh` (the host side end to end in a throwaway container).

`desktop/` (Rust, `sudostamp-desktop`; docs/DESKTOP.md, desktop/README.md): pure modules with the
tests -- `event` (the probe's datagram, hostile input), `pam` (phone address from the SudoStamp
block), `keys`, `agent` (REQUEST_IDENTITIES, 4 s, framed reads), `pause`, `doctor`/`setup` (the
installer's `--json`), `history`, `track` (approved = sudo has a child that is not a PAM helper),
`state`/`engine` (the tray state) -- and thin edges: `listener` (the 0700/0600 socket), `notify`
(zbus), `tray` (ksni), `window` (egui), `exec` (the only process starter; privileged = `pkexec` on a
root-owned installer), `daemon`. Packaging: `packaging/aur-desktop/`, its own AUR package so the
host package stays `arch=any`.

Host side, per distribution, without a phone:

```sh
podman run --rm -v "$PWD":/src:ro <image> bash /src/tools/test/e2e.sh   # CI: host-e2e matrix
```

Do not edit `e2e.sh` while a run is reading it: bash reads scripts as it goes. Copy the tree to
a snapshot first if you need to keep working. Runtime state outside the repo: the key in the phone's TEE,
`/etc/authorized_keys/<user>.keys`, `/etc/pam.d/sudo`, `/usr/local/sbin/sudostamp-{is-local,probe}`,
`/var/lib/sudostamp/backups/`, `/var/lib/sudostamp/pam_rssh.built` (the record of the module this
installer built: `uninstall` removes only that, `doctor` reads the patch state from it).

## Conventions

- Zero third-party runtime dependencies is a security property: `dependencies {}` holds JUnit
  (test-only) and nothing else. No AndroidX.
- `minSdk = 30` is the floor of the hard gate (`setUserAuthenticationParameters`). Do not lower it.
- Comments explain WHY, usually the failure that taught it. Keep that density and tone.
- Fail closed: every error path in the agent ends in `SSH2_AGENT_FAILURE` or a closed socket,
  never a signature. Every error path in the host tooling ends in the password still working.
- `.editorconfig`: UTF-8, LF; 4-space kt/kts/xml, 2-space yml/sh.
- A verified change is committed **and pushed to a feature branch** in the same breath, so CI
  always runs the newest commit; committed-but-unpushed work counts as unfinished. Open the merge
  request with `git push -o merge_request.create -o merge_request.target=master origin <branch>`.
  Agents never push to `master` or merge: the owner merges (merging can start a release).
- Commits: imperative subject, a body that says why and what was verified. Log notable changes
  with evidence in `docs/STATUS.md` and user-visible ones in `CHANGELOG.md`; bump `versionCode`.

## Pitfalls (each one cost a session)

1. pam_rssh sends REQUEST_IDENTITIES then SIGN_REQUEST on **one** connection. Serve frames until
   EOF; `readFrame` returns `null` on a clean EOF. A test that reconnects per request hides this.
2. `POST_NOTIFICATIONS` must be requested at runtime; the notification *is* the prompt. Symptom:
   only `Suppressing notification … by user request` in logcat.
3. Channel importance, sound and vibration are frozen at creation: `sudostamp-listener` (LOW) and
   `sudostamp-approval-v2` (HIGH, alarm tone, strong vibration; `ApprovalAlert`) must stay separate
   channels. There are three: `sudostamp-approval-v2` (rings), `sudostamp-approval-quiet` (the same
   request once seen: LOW, silent) and the old `sudostamp-approval`, which `ensureChannels` deletes.
   Changing the approval alert means a new id and deleting the old one.
4. A visible activity gets no `onResume` when a request lands: the service calls `onChange`, and
   `sync()` prompts. Prompt only from a resumed activity.
5. A request must resolve exactly once (`Approval`): the listener's timeout and a late fingerprint
   race. Show "Approved" only when `approve()` returned true.
6. `System.nanoTime` and Java timeouts stop while a dozing phone is suspended. Budgets use
   `SystemClock.elapsedRealtimeNanos()`; the approval wait holds a wake lock.
7. Approval flash then `finishAndRemoveTask()` after 750 ms; a new request cancels the close
   (`ui.removeCallbacksAndMessages(null)`). Use the `Handler` field, not `View.postDelayed`.
8. SSH ECDSA signatures are 70–74 bytes (length-prefixed mpints, `0x00` pad on a set top bit).
   A checker expecting 64 is wrong; `SshSig` is right.
9. `verify.sh` needs `--rerun-tasks` or Gradle reports green having run nothing; results are under
   `test-results/testDebugUnitTest/`. apksigner/aapt2 need `java` on PATH.
10. pam_rssh args: no spaces inside any argument; `${user}` not `%u`; always set `ssh_agent_addr`
    (unset falls back to `$SSH_AUTH_SOCK`); root-owned `auth_key_file` and directory.
11. In `Paint().apply { }`, a bare `color` is the Paint's own property: a parameter named
    `color` is shadowed, and `color = color` silently paints black. Name it `tint`.
12. After deleting or renaming resources, a stale incremental build can fail with
    `resource … not found`; `./gradlew clean` first.
13. Notification channels must exist before the user can configure them: `ensureChannels()` runs
    at start. And `cmd notification set_dnd on` is *total silence*, where nothing breaks through;
    test the channel override with `set_dnd priority`. Samsung's One UI has no per-channel
    override switch at all; its DND page has an app allow-list, which is where the app links.
14. The installer inserts a marked block (`# >>> SudoStamp >>>`) above the first auth rule and
    never rewrites the rest of the file. Debian's first auth rule is `@include common-auth`;
    openSUSE has no `/etc/pam.d/sudo` at all until an override is copied from `/usr/lib/pam.d`.
15. pam_rssh v1.2.1's lockfile needs Rust >= 1.88; Debian 13 and Ubuntu 24.04 ship older. Install
    only commands that are missing: RHEL images carry curl-minimal, and asking for `curl` is a
    package conflict. Minimal images lack diffutils, so tests compare with `cksum`.
    openSUSE sudo defaults to `targetpw` (authenticates as root, so pam_rssh looks up
    root.keys and never asks the phone). Under `pipefail`, `cat a b | grep` fails when `a` is
    missing even if grep matched: it once silently skipped that whole test block.
16. A release-signed APK cannot be installed over a debug-signed one (different keys): switching
    means uninstalling, which deletes the Keystore key and needs a new `install.sh stage`.
    `docs/RELEASING.md`. In CI YAML, a script line containing `: ` inside a plain scalar parses
    as a mapping and invalidates the whole pipeline: quote the line.
17. The release build is shrunk by R8 (~110 KB) with no `-keep` rules. Anything reflection-like
    would break it silently, and unit tests run on the unshrunk code, so after touching
    `proguard-rules.pro`, the manifest or anything loaded by name, re-test the shrunk, signed
    build on a device: approval, Deny from the notification, restart on update
    (`docs/RELEASING.md`).
18. Dependency verification (`gradle/verification-metadata.xml`) must be regenerated after any
    dependency or AGP/Kotlin bump, FROM AN EMPTY CACHE in the CI image, or CI fails on artifacts
    your local cache already had (parent POMs, `.module` files). See docs/RELEASING.md.
19. The installer must never let root open, copy or chmod a path inside a user-owned directory:
    read it with `sudo -u "$TARGET_USER" cat`, write the result as root. Root temp files go in
    `root_tmp`. Python as root is `python3 -I`.
20. Pairing (Pairing.kt, PairingSession.kt, tools/pair.py) has test vectors in PairingTest (and
    QrPairingTest for qr-v1) that tools/pair.py must reproduce: change both sides together. The QR
    secret never goes on a command line (stdin only: `discover --qr-stdin`, `setup --json --qr`).
    `site/` (its own site, CI job `site`) must keep naming QrLink.HOST and the release certificate:
    `site/build.py --check` fails otherwise. Never allow a second exchange per
    arming (it re-enables the grinding attack). pair.py reads the code byte by byte from fd 0, so
    a scripted `code\nyes\n` reaches both prompts.
21. Android's mDNS responder ignores legacy-unicast queries and rate-limits multicast replies
    to 1 per second per record. Discovery must listen on 5353 and repeat its query; a single
    query from an ephemeral port finds nothing on a real phone even though avahi and test
    containers answer it. pam_rssh's address is an IP literal only (multisock parses
    `std::net::SocketAddr`): no hostnames.
22. Java's `isSiteLocalAddress` is false for `fd..` IPv6 (it only means deprecated `fec0::/10`):
    `Net.isUniqueLocal` is the real test. The app picks the stable IPv6 address by interface
    identifier == link-local's (temporary addresses are random); `tools/pair.py stable_address`
    does the same and `NetTest.kt` / `tools/test/test_pair.py` use the same addresses.
    A hand-written probe must read replies in a loop: the app writes the length prefix in small
    pieces, and a single `recv(4)` can return fewer bytes (it once looked like "closed").
23. `adb install -r`, never uninstall: uninstalling destroys the Keystore key, and the host's pinned
    key no longer matches.
24. Attestation (Keys.kt, PairingSession.kt, tools/pair.py, tools/attest.py): the challenge is
    `Pairing.attestChallenge` and pair.py must recompute it exactly (vector in both test suites).
    Never serve `attest-v1` outside an open, finished pairing, or for any key but its own. Never
    check the chain with `openssl verify` (CA:FALSE in real Pixel 2 chains) or trust the system
    store; trust only the pinned roots, and refuse only on what a Google-rooted chain says, never
    on a chain that merely failed to verify. `attest.py` must stay in `scripts/bundle-host.sh` and
    the AUR PKGBUILD file lists, or pairing silently loses its attestation. Refresh the roots from
    https://developer.android.com/privacy-and-security/security-key-attestation when Google
    announces one (the pins and a test enforce each copy).
25. The pam_rssh timeouts patch is a pinned artifact: change it and you must change `PATCH_SHA256` in
    `install.sh` (the e2e checks the two agree, and that a tampered or non-applying patch is refused).
    Its 75 s sign limit is coupled to `AgentService.APPROVAL_TIMEOUT_MS` (60 s) and must stay above it.
    pam_rssh retries a failed call 3 times on the same stream: the patch makes a timeout final and puts
    one deadline over all attempts, or three stalls would triple the wait. The e2e stall test needs
    ~75 s on purpose; the mock phone is thread-per-connection so a held signature does not block the next sudo.
26. `doctor` must never write (no `root_tmp`, `write_atomic`, package manager); the e2e compares
    checksums and listings before and after. `uninstall` runs the PAM step first because that is the one
    that can refuse (damaged markers), and deletes the backups last, only after the sanity check passes.
    Use a variable, not `grep | grep -q`, when the first command's output matters under `pipefail`.
27. Arch: `pacman -Sy` + `-S` on a stale image is a partial upgrade (openssl moves under curl). The e2e
    uses `-Syu`; refresh a local image with `podman pull archlinux:latest` before trusting a failure.
28. `pam_exec` runs its command with the caller's REAL uid unless given `seteuid`, and sudo's real
    uid is the user's: under sudo the probe is the user, with no privilege (`id` in a probe
    shows it). So `setpriv --init-groups` there fails (EPERM) and nothing was sent: the probe runs
    its helpers as it is when `id -u` is the PAM user's, and drops with `setpriv` only from root.
    Test both: the sudo flow (user) and the probe run directly as root (the drop, and a symlink in
    the user's directory that must reach nothing of root's).
29. Anything under `/run/user/<uid>/sudostamp/` is the user's: only ever opened by the user's uid,
    never a FIFO-blocking read (regular files only; the sender has a 30 ms send timeout and a 70 ms
    alarm, and `timeout -s KILL 0.25` around each helper), never a decision that can make a sudo succeed. The probe's exit status and its 4 s phone
    check must stay what they were whatever happens there; the e2e compares them and times the probe
    (fastest of 9 runs against the bare `check`, under the 500 ms cap). A timing test that uses one
    run, or asserts a speed instead of the cap the code enforces, is a flaky test: CI runners
    took 85-140 ms just to start python.
30. `--json` keeps stdout for JSON only. `setup --json` moves fd 1 to stderr (`exec 3>&1 1>&2`) and
    writes events to fd 3; pair.py's own stdout is the key line captured by `$(...)`, so its question
    goes to fd 3 too (`--json-fd`) and its failure reason to a file (`--fail-out`). JSON strings are
    made in bash, not python3 (setup runs before python3 may exist; doctor must stay self-contained):
    printable ASCII only. Every doctor check carries a stable id: renaming one breaks the app.
    `doctor` as non-root says "needs root" (WARN) for what only root can read, in both forms.
31. The desktop app reads three things from the host side by name: the event schema, doctor's check
    ids, and the helpers' file names (`sudostamp-probe`, `sudostamp-is-local`), which
    `desktop/src/track.rs` must ignore among sudo's children or "approved" would fire before the
    phone is asked. Change any of them on both sides in one MR. Its tests run as root in CI: a
    test that wants a file "not root's" must make it writable by others instead.
32. `sudostamp ask` must never be able to run something nobody approved, and never hang. It runs
    `sudo -k` (no cached credentials, ever) in a new session (no controlling terminal: a refused
    approval cannot become a password prompt), and the runner takes the script only from stdin,
    checked against the hash in its argv, before anything runs. sudo's argv is the description the
    desktop, sudo's log and the phone show: its format (`sudostamp-run <sha256> <agent> -- <why>`)
    is parsed in desktop/src/text.rs and the app's Context.kt; change all three together. Root
    never opens a path the agent names. The runner is Python inside single quotes in a shell wrapper: no
    apostrophe anywhere in it (test_ask.py checks). sudo prints PAM messages on stdout, so the
    runner marks where the script's output starts and ask splits there.
33. `sudostamp input` reads what setup wrote, by the same names: the pinned key is
    `<keys>/<user>.keys` (pam_rssh's `auth_key_file`), the host key `~/.config/sudostamp/host-key.pem`
    (setup runs `keygen` under `sudo -u <user> -H`, which resets XDG_CONFIG_HOME). A test fixture
    that invents its own layout passes while the real one fails: build fixtures from install.sh's
    names (test_secret_input.py holds them together).
34. Mutation runs on Python: run with `python3 -B` and no `__pycache__`. Two mutants of the same size
    written within one second reuse the first one's bytecode (the cache checks mtime and size), and
    the second "result" is the first mutant's.
35. The two-address PAM block (docs/DESIGN.md, "LAN first, then the tailnet") counts lines: `default=1`
    skips one pam_rssh, `default=2` skips the tailnet pair. A line added inside it means recounting;
    e2e step 12k shows a wrong count as a second prompt after a Deny, or a password that fails.
