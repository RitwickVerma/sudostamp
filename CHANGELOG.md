# Changelog

Versions are the app's `versionName`. The host-side tooling is versioned with the repo.

## Unreleased

### Approve away from home, over Tailscale
- The phone can now accept a computer over Tailscale (or headscale) when it is not on the same
  network. It is off unless you turn it on, for one computer at a time: pair the computer again with
  its Tailscale addresses, and the phone shows *Also accept this computer over Tailscale*. Turning
  that on needs your fingerprint. On a Linux computer, set it up with `sudo sudostamp setup --tailnet`
  (below).
- Only that computer's exact addresses are accepted, never the whole tailnet. Over Tailscale it can
  ask only in its own name, and it cannot pair. Every request still needs your fingerprint, and the
  approval screen says *Over Tailscale*.
- It counts only on the Tailscale account the phone used when pairing: be connected to it while you
  pair, and pair again if the phone's Tailscale address changes.
- *Turn off* in the list of computers stops it at once. To turn it on again, pair again.
- Secret requests (`sudostamp input`) work over Tailscale too, for a computer you accepted that way.
- Nothing changes for computers you have already paired, or on your own network.

### Away from home, over your tailnet (Linux computers)
- **`sudo sudostamp setup --tailnet`** pairs as usual and also remembers the phone's Tailscale address.
  Sudo still asks over the LAN first; only when the phone is not there does it try the tailnet. A
  Deny is final: the phone is never asked a second time over the other path. It needs an app that
  supports it, Tailscale on both devices, and pairing again. If the phone's Tailscale is off while
  pairing, or you did not turn it on for this computer on the phone, setup says so and stays LAN-only.
- `stage`, `test` and `apply` take the address by hand: `--tailnet-phone 100.64.0.10:7777`. Only
  Tailscale's own ranges are accepted.
- With no phone at either address the password prompt still comes after about 4 seconds.
- `doctor`, `sudostamp ask --check` and the desktop app check both addresses: ready if either answers.
- Not on macOS or FreeBSD, whose PAM cannot skip a line. Without the option nothing changes: the
  lines in sudo's PAM file are the same as before.

## 2.1.0 — 2026-12-17

Approval requests now ring until you answer, and on a locked phone the approval screen opens by
itself. Paired computers need no change.

### Approvals are harder to miss
- An approval request now rings like a call: the phone's alarm tone and a long vibration repeat
  until you answer or the 60 seconds run out, instead of one ding. Silent mode and Do Not
  Disturb still apply. It stops ringing when the approval screen is showing it.
- On a locked phone a sudo request opens the approval screen by itself, showing only the
  computer's name; the fingerprint is still needed. Secret requests only ring. On Android 14+ you
  may have to allow this once: the setup screen shows a *Lock screen* row with a button for it. The
  screen waits for your tap on *Approve*, which asks for your screen lock first and then the
  fingerprint; the ringing goes on until the fingerprint prompt opens.
- The setup screen says when the approval sound has been turned down in system settings.
- The approval notification channel is new; the old *Approval requests* entry in system settings
  is replaced, and any change you made to it (such as the Do Not Disturb override) is to be made
  again.

### Desktop
- serde_json updated to 1.0.157 for RUSTSEC-2026-0649. SudoStamp does not use the affected
  `RawValue` type.

## 2.0.0 — 2026-11-24

Programs on a paired computer can ask your phone for a secret, which you type or fill and approve
with your fingerprint. Pair again to use it. Pairing by code now ends with one confirming tap on
the phone.

### Secrets
- **`sudostamp input <name> --why <text>`** asks the phone and writes the secret to the program that
  needs it, never to the screen, a file or a log: `RESTIC_PASSWORD_COMMAND='sudostamp input restic
  --why "weekly backup"'`. The phone shows the computer, the name and the reason; you type it or let
  your password manager fill it, then touch the sensor. The phone keeps nothing.
- Only a computer paired with 2.0 can ask, and only that computer can read the answer
  ([SECURITY.md](SECURITY.md), *Secrets typed on the phone*). Computers paired before keep working
  for sudo; pair one again to use secrets.
- The history shows secret requests: what was sent and to which computer, and requests that were
  turned away without their text. A denied or timed-out one says that nothing was sent.
- A newly paired computer can ask for secrets only after you have approved one of its sudo
  requests. The secret screen shows the address the request came from and when that computer was
  paired, so two machines with the same name can be told apart.
- Pairing a computer again with the same host key replaces its old entry on the phone.
- Pairing by code ends with one question on the phone: *did the computer say the codes match?*
  The computer is recorded only after your Yes, so a pairing altered on the network can no longer
  leave an entry behind; setup waits for that tap. Tapping No there shows *Not paired*, and the
  computer stops waiting at once.
- `sudostamp input` refuses a named pipe (`mkfifo`) as stdout: others could open it.
- The reachability check no longer skips the phone when the key file has a comment line.

### Approvals
- **A sudo request from an address the computer has not used before now carries a warning**, even
  for a trusted computer. Any device on your network could already ask in a paired computer's
  name (the phone lists its keys to anyone who asks); approving such a request gave it nothing
  usable, but the screen looked like an ordinary request. It now names the address the computer
  is known by. The usual address is the one it paired from or its last approved request's, so an
  approval from a new address clears the warning next time. Found by the 2.0 security review;
  SECURITY.md said such a device could not prompt at all, and is corrected.

### Desktop
- A sudo notification is shown only for a real sudo (running as root on your behalf): a program
  that just calls itself `sudo` can no longer put a harmless-looking command on screen, and a flood
  of forged events can no longer push the real one out. Under `hidepid` no sudo events are shown.
- The app runs only the installed `sudostamp` and a root-owned `pair.py` with `/usr/bin/python3`;
  the `SUDOSTAMP_*` overrides need a build with `--features test-hooks`.
- The AUR package `sudostamp-desktop` needs `sudostamp>=1.7.0`. The AUR package `sudostamp` no
  longer pulls in the AUR's `pam_rssh`: setup builds its own pinned, patched module.
- `sudostamp input` writes only to a pipe. It refuses a terminal (unless `--to-tty`), a file, a
  closed stdout, or stderr in the same pipe (`2>&1`), before it asks the phone.
- A flood of refused requests can no longer push your own approvals out of the history.

### Computer
- Setup makes a key for this computer (`~/.config/sudostamp/host-key.pem`) and pairs with it. Secrets
  need `python3-cryptography`; without it, setup pairs for sudo only and says so.

## 1.7.0 — 2026-11-17

Pair by scanning a code: nothing to type.

### Pairing
- **Scan to pair.** The desktop app shows one QR code. Point the phone's camera at it, tap **Pair**,
  and the computer finds the phone by itself and asks for its own password: no list of phones, no
  code to type. Without SudoStamp on the phone yet, the code opens Google Play first. The code is
  a one-time secret, new every two minutes; both sides prove it over the address dialled, so a relay
  fails, and a message without it is refused without effect. Typing the 6-digit code stays, as
  "Pair with a 6-digit code instead", and is still what the terminal setup does
  ([docs/DESIGN.md](docs/DESIGN.md), *Pairing by QR code*).
- **SudoStamp's own site**, https://sudostamp.ritwickverma.dev: the pairing link's page, the proof
  that lets the camera open that link in the app, and the privacy policy, built from this repository
  (`site/`) and deployed by CI to a project of its own.

### Computer
- `sudo sudostamp apply` reuses the phone address of the block it updates: `--phone` is only needed
  for a new one. `status` and `doctor` now both point there for a block an older version wrote.
- The desktop window: a bigger code that renews itself, the steps in one place, "Close" after
  pairing.

## 1.6.0 — 2026-11-16

SudoStamp on the desktop, and a safe way for agents to ask for root.

### Agents (new)
- **`sudostamp ask`**: the one way for a program acting for you (Hermes, Claude Code, a script) to
  run something as root, approved on the phone like any sudo. It checks first that the phone can be
  asked (exit 75 and the reason otherwise, nothing asked), asks for a fresh approval every run
  (`sudo -k`), never drops to a password prompt nobody can answer (exit 77, nothing ran), and runs
  exactly the script whose SHA-256 the approval named: the root runner `sudostamp-run` takes it only
  on stdin, checks the hash, and keeps a root-only copy of what ran. `--json` for programs.
  Where a NOPASSWD rule would let sudo skip the phone, it refuses (75) instead of running unasked.
- **The agent, the reason and the script's hash are in sudo's own command line**, so sudo's log, the
  desktop notification ("hermes: rebuild pam_rssh (script a3f9c2d1e0b7a44c…)") and the phone all show them.
- docs/AGENTS-SUDO.md: how to use it, exit codes, and what the description does and does not guarantee.

### Phone
- **The approval says what an agent's sudo is for** (`context-v1@sudostamp`, sent by the 1.6 probe
  for `sudostamp ask` runs only, never an ordinary command line): the agent, its reason and the
  script's SHA-256, labelled as a report from the computer's address that nothing verifies. Two
  different descriptions for one request show a red warning and neither text. It is on the approval
  screen only, never in the notification, and the history lists it with the hash.
- A phone with 1.6 works with older computers, and a 1.6 computer with older phones: neither
  side depends on the description.

### Desktop (new, Linux)
- **Set up without a terminal.** Installed but not set up, the tray says "Not set up" and opens
  the setup by itself the first time: get the phone app (a QR code or a Google Play button), pick the
  phone (it is found by itself), type the 6-digit code, approve the change with your password in
  the system's own window. Checks that need root are a button, not a command to type.
- **`sudostamp-desktop`**, a tray app (AUR `sudostamp-desktop`). It runs as you, holds no key and
  is not part of how sudo authenticates: without it, sudo behaves exactly the same.
- **A tray icon** that says Ready, Phone away, Paused or Needs attention, from the phone's live
  answer and `doctor`, checked at start, when the menu opens, after each sudo and every 5 minutes.
- **Notifications that name the command**: "`sudo pacman -Syu` is waiting for your phone", then
  Approved, Not approved (the password) or Phone not reachable (the password). The phone itself
  cannot show this: pam_rssh sends it only a challenge.
- **Pause on this computer** from the tray, until resumed or for an hour: sudo goes straight to the
  password and the phone hears nothing. It ends at logout or reboot.
- **A window** with Status (doctor's checks, a Fix button for each, run through `pkexec` and the
  installer) and Pair a phone (discovery, the 6-digit code, the key's attestation), plus the last
  100 sudo requests on this computer. GNOME shows tray icons only with the AppIndicator extension.

### Computer
- The probe tells the desktop app what sudo is doing (asking, skipped, not approved) over a socket
  in your runtime directory. It sends as you, never as root, so nothing planted there can make root
  send or read anything; every failure is ignored and each step is killed at 250 ms (about 20 ms
  in practice).
- The sudo block gains one line after pam_rssh, a hook whose result never counts. `setup` and
  `apply` update an older block; `status` and `doctor` say when a block predates it.
- **Pause flag**: an empty `/run/user/<uid>/sudostamp/paused`, or one holding a future unix time,
  makes sudo skip the phone. Read as you, never as root.
- `doctor --json` and `setup --json` for programs. `doctor` now runs without root and says
  "needs root" for what it cannot read (a non-root `doctor` can now exit 2).
- A failed pairing no longer prints a stray "No such file or directory".

## 1.5.0 — 2026-11-12

Includes 1.4.1, which was prepared but never published on its own.

### Phone
- **Approve from the lock screen.** Tap a request's notification on a locked phone and the
  approval opens over the lock screen with the fingerprint prompt already up. Only that request:
  every other screen of the app still needs the phone unlocked, and a launch while locked draws
  nothing. Every signature still needs your finger.
- **Request history.** The last 100 requests the phone decided, newest first: approved, denied
  (in the app or from the notification), timed out, and refused without asking you, with the
  reason (unknown device, not a sudo challenge, outside your network, too many requests, right
  after an approval, cooling down). A request you did not make is how you would notice a computer
  misusing its pairing. Kept only on the phone, never backed up, and clearable.
- **Away mode and a Quick Settings tile.** Stop listening for an hour, eight hours or until you
  resume; sudo goes straight to the password meanwhile. Away lasts through a restart of the phone,
  and the ongoing notification has **Resume**. The tile shows Listening or Away.
- **Keys can prove where they live.** A key made while pairing carries a hardware attestation for
  that one pairing, and the phone hands its certificate chain to the computer that just paired,
  while the pairing screen is still open and to nobody else.
- Accessibility: the fingerprint mark, the countdown and the result are spoken by TalkBack, the
  layouts hold at the largest font size, and nothing depends on animation.
- The signature reader accepts only canonical signatures (hardening; the Keystore never produced
  anything else).
- From 1.4.1: a computer that still runs an installer from 1.3 or older gets **Update the computer
  first** on the phone instead of only "refused".

### Computer
- **sudo can no longer hang on a phone that goes quiet.** The pam_rssh that setup builds carries a
  small reviewed patch with network timeouts (connect 5 s, key list 10 s, signature 75 s, above the
  phone's 60 s window), so after at most 75 s the password prompt comes. The patch is pinned by
  SHA-256. setup, stage and apply rebuild an older unpatched module; a distribution's own pam_rssh
  is never overwritten. macOS and FreeBSD are not covered (see SECURITY.md).
- **Setup checks that the phone's key is in secure hardware**: it verifies the attestation chain
  against Google's roots (kept in the repository) with Python and `openssl` only, and prints
  `Key attested: StrongBox`, `Key attested: TEE` or `Key NOT hardware-attested (reason)`. A chain
  that says software, or belongs to another key or pairing, refuses the pairing. One that cannot be
  checked only warns, unless `--require-attestation`. `status` shows the result.
- **`sudostamp doctor`**: read-only, one OK, WARN or FAIL line per check (platform, PAM block,
  module, helpers, pinned key, phone, address drift) with the exact command that fixes each problem.
- **`sudostamp uninstall`**: removes everything SudoStamp installed and nothing else, asks first
  unless `--yes`, and ends by checking that sudo still asks for your password.
- Discovery no longer stops on one malformed answer from another device on the network.

### Releases
- Each release carries CycloneDX SBOMs for the APK and the installer, listed in the signed
  `SHA256SUMS`; `release.sh ship` has CI rebuild the published APK from the tag and fails if the
  bytes differ.

### Tests
- Fuzz and property tests for every parser of untrusted bytes (agent frames, signatures,
  addresses, pairing, mDNS, `--phone`), seeded and replayable; 35 million cases in a long run.
- Host end to end on every distribution: a phone that stalls the signature (with a control run
  proving the test fails without the patch), doctor in six states and never writing, uninstall to
  a byte-identical stack, attestation warnings and `--require-attestation`.
- Attestation checked against real chains from five phones published by Google, and on an
  emulator's Keystore end to end.

## 1.4.1 — 2026-11-12

Keeps every channel in step, after the AUR stayed at 1.3.0 while the app was 1.4.0 and pairing
failed for Arch users with "the phone refused to pair".

### Phone
- A computer that tries to pair with the protocol of SudoStamp 1.3 or older now gets a clear
  screen on the phone, **Update the computer first**, naming the computer and how to update it,
  instead of only "refused" on the computer. Pairing is still refused, as before.
- Signed builds are now byte-for-byte reproducible too: the Android build's encrypted
  "dependency info" block (random on every build, and flagged by F-Droid/IzzyOnDroid) is off. The
  app has no dependencies, so it carried nothing.

### Releases
- `scripts/release.sh ship` publishes to every channel and checks them: GitLab, the AUR
  (`scripts/publish-aur.sh`: build, push, read back) and Google Play (`tools/play_publish.py`:
  bundle plus the store listing from `fastlane/metadata/`). It is re-runnable after a failure.
- `scripts/check-channels.sh` checks that GitLab, the AUR and Play serve one version; CI runs it
  daily and fails when a channel falls behind.
- The README links Google Play.

## 1.4.0 — 2026-10-24

**Security release.** Fixes every finding of a four-part security audit (2026-10-23: the app, the
host installer and PAM stack, the release chain, the protocol). **Pairing changed**: after updating
the app, pair each computer again (`sudo bash sudostamp-setup.sh`), then remove "Computers paired
before 1.4" from the app's list. Until then the old pairing keeps working, flagged on every request.

### Phone
- **One key per computer.** The phone makes a separate Keystore key for every computer it pairs
  with, and the approval screen and fingerprint prompt name the computer the key belongs to. A
  signature made for one computer no longer verifies on another, and a request relayed from one
  computer into another's sudo cannot borrow its name.
- **Devices that never paired cannot prompt at all**: a sign request for any other key is refused
  before anything is shown.
- **Pairing v2** commits to the address the phone was dialled on: something that answered
  discovery first and passed everything through unchanged used to get its own address pinned into
  sudo's configuration. It is now refused.
- A computer is marked *new* until one of its requests is approved; finishing pairing alone grants
  nothing. Any second pairing attempt while the pairing screen is open cancels the pairing, even
  one that already finished (an attacker racing your computer is cancelled when yours arrives).
- **No automatic fingerprint prompt** except for the request whose notification you tapped. A
  request arriving while the app is open waits for *Approve with fingerprint*, and every request
  is refused unprompted for 3 s after an approval, so a request queued behind yours cannot read as
  "sudo asked twice". Deny in a notification only ever denies that notification's request.
- Rate limits per computer and overall (4 unapproved requests in 10 minutes), instead of per IP
  address, which changing addresses defeated.
- Serves only peers on the Wi-Fi or Ethernet subnet a connection arrived on: no longer mobile
  data (carriers' 10.x networks), VPNs or tethering. Loopback only in debug builds.
- Refuses to create a key the Keystore would put in software instead of secure hardware.
- The app lists paired computers; **Remove** deletes that computer's key.
- Pairing ends when its screen is left (the screen stays on while it is open), and the phone stops
  advertising itself once a computer has started pairing.
- Touches through another app's overlay are dropped on Android 11.

### Computer
- **Sudo no longer hangs when the phone does not answer.** pam_rssh has no timeout; a check in
  front of it (`sudostamp-probe`) skips it unless the phone answers with this user's key within 4 s,
  so a dead phone, another device on its old address, or anything that accepts and never answers
  goes straight to the password.
- The PAM block's helper lines use `[success=ignore ignore=ignore default=1]`. 1.3's
  `[success=ok …]` made the gate's success count as authentication: on a sudo stack with no
  required module below the block, every check failing would have let sudo through. The stacks the
  installer supports were not affected; re-run setup to update the block (`status` says so).
- `--phone` is checked character by character and must be an IP literal and port: a value with a
  second line was written into the PAM file as a second rule.
- Rollback refuses damaged markers (a BEGIN without its END removed the whole auth stack) and never
  leaves a file with no auth rule.
- Backups moved from `/etc/pam.d` (where every file is a PAM service) to
  `/var/lib/sudostamp/backups`; old ones are moved there on the next setup or rollback. The scratch
  test service is always removed.
- pam_rssh is always built from the pinned commit; the unpinned AUR-helper path is gone.
- The installer sets its own `PATH`; discovery drops implausible answers and cleans displayed names;
  the phone menu takes a number and nothing else.
- macOS (experimental): the module goes to `/opt/sudostamp/lib`, and only if every directory on the
  path is root-owned and not writable by others.

### Releases
- **The installer is signed.** The documented command and the app download `sudostamp-setup.sh` and
  its `.sig` and verify them (`ssh-keygen -Y verify`, key in `keys/allowed_signers`) before running
  anything as root; `SHA256SUMS` is signed too. Files on the release page could be replaced after
  publishing.
- **CI no longer signs anything.** GitLab hands protected variables to every job of a protected
  ref, on a runner shared with other projects; signing and publishing now run only on the
  maintainer's machine (`scripts/release.sh publish`).
- Gradle's execution history (hashes of the keystore passwords) stays in tmpfs during a signed
  build. The secret scan refuses key files by name and knows age keys and the vault's entries.

### Tests
- End to end on all seven distributions, what must **not** work: a relay during pairing, a phone
  that stalls, a phone with a key nobody pinned, no phone at all, a hostile `--phone`, the gate
  flags against real libpam, rollback of a damaged block.
- Unit tests for the computer list, the rate limiter, pairing v2 (same vectors on both sides), the
  LAN rule, and the length check that could overflow.

## 1.3.0 — 2026-10-22

**First public release.** Everything below this line was developed and verified before the
repository was published. The release APK is signed by the release key
`7B:CB:0B:51:24:61:97:B9:BB:99:77:9E:09:A3:AD:CB:BA:EB:2D:59:A0:ED:EC:F8:D2:E8:BE:67:84:4D:06:57`
(earlier debug builds are not: switching to it needs an uninstall, see docs/RELEASING.md).

### Release process
- Releases follow `scripts/release.sh prepare` (release branch + merge request), a tag on the
  merge commit, and a tag pipeline whose signing job is manual. The signing key lives in a SOPS
  vault, opened by its own age key; the APK certificate is pinned and checked on every build.
- `release-check` (versions, store notes, dated changelog, listing) runs first on every tag.
- `gitleaks` scans the full history on every pipeline; a pre-commit hook (`scripts/setup-dev.sh`)
  scans staged changes.

### An address that survives DHCP changes
- sudo's config holds the phone's address as a literal (pam_rssh parses `std::net::SocketAddr`:
  IP and port only, no hostnames), so a new DHCP lease made sudo quietly fall back to the
  password until `setup` was re-run. The phone now has a stable address to give out:
  - the listener is dual-stack (IPv4 clients still work; checked on an emulator and the real
    phone);
  - discovery and the pairing screen offer the phone's **unique-local IPv6 address** (`fd..`,
    from the router) when one exists whose interface identifier matches the link-local address
    (Android's temporary privacy addresses are random and never chosen); otherwise IPv4;
  - the LAN check knows `fc00::/7` (Java's `isSiteLocalAddress` is true for IPv6 only in the
    deprecated `fec0::/10`) and still refuses global IPv6;
  - `--phone` and the installer accept `[addr]:port`; tested through the real pam_rssh.
- Honest limits: it follows the phone's Wi-Fi hardware address and the router's prefix, so a
  change of "random MAC" setting or of the router's prefix still breaks it (the failure is the
  password prompt, fixed by re-running `setup`); networks without a router-assigned `fd..`
  prefix keep using IPv4 and need a DHCP reservation. Link-local addresses are not used: they
  need an interface number that differs per computer.

### Discovery that works with real Android phones
- Discovery found the phone only where avahi was running. Android's mDNS responder (AOSP
  `MdnsRecordRepository`, confirmed by a capture against a real phone) never answers
  legacy-unicast queries, and skips any record it multicast within the last second, which is
  where the old single query landed right after the phone's own announcement.
- Now: avahi if present; otherwise listen on 5353 for the whole window (catching the phone's
  announcement the moment it starts advertising) and repeat the query every 1.5 s, alternating
  QM/QU. `setup` opens one listening window before asking you to tap, and returns the moment
  the phone appears. Real phone, no avahi: found 0.1 s after tapping *Pair a computer*.
- When nothing is found, `setup` says why it usually happens (firewall without mDNS, Wi-Fi
  client isolation) before asking for the address.

### Distribution
- No clone needed: every release publishes `sudostamp-setup.sh`, a single, deterministic file
  (`scripts/bundle-host.sh`) holding the installer and its helpers. `curl` it, check it, `sudo
  bash` it. The phone's pairing screen shows the command. Tested on all 7 CI distributions.
- AUR package (`packaging/aur/`): `yay -S sudostamp`, then `sudo sudostamp setup`.
- Release CI publishes to the generic package registry with a stable "latest" link, attaches the
  APK only when the signing key is configured, and still ships the host installer without it.
- Store metadata for IzzyOnDroid / F-Droid (`fastlane/`).
- Fixed: the scripts were not executable in git, so `sudo tools/install.sh` failed with "command
  not found". CI now checks it.

### One-command setup with pairing
- `sudo tools/install.sh setup` does everything: finds the phone on the LAN (mDNS, only while the
  phone's pairing screen is open), pairs, installs pam_rssh, tests on a scratch PAM service, and
  turns it on for sudo. The phone side is one tap: **Get started** creates the key and waits.
- **Pairing replaces the "compare the fingerprint, type yes" step**, the weak point of setup:
  numeric comparison with a commitment (Bluetooth-style). The person types the phone's 6-digit
  code into the terminal; one attempt per tap on the phone, so the code cannot be ground down.
  Cross-language test vectors (Kotlin and Python), a relaying man in the middle in CI.
- Fixed: running `apply` twice inserted a second SudoStamp block (two pam_rssh lines, each asking
  the phone). Re-running is now idempotent.
- `setup` migrates an older whole-file SudoStamp install (after asking), from its backup.
- New: `--key` pins a pasted key with no network involved; `--yes` for unattended migration.

### Security audit (2026-10-15)
- **Fixed: a hostile phone could pin a second key.** During `install.sh stage`, the phone's key
  comment was written verbatim into the root-owned pinned-keys file; a newline in it added another
  line. An impostor at the phone's address (or a man in the middle) could relay the real key as
  line 1 and its own as line 2: the first fingerprint shown matched the phone screen, and
  pam_rssh accepts any key type in that file. The answer is now parsed strictly and the comment
  discarded. Demonstrated before the fix, regression-tested in `tools/test/e2e.sh` on 7 distros.
- **Fixed: root followed user-controlled paths in the installer** (the built module, the gate
  script, the rustup binary: copy and `chmod` through a symlink) and wrote temporary files at
  guessable `/tmp` names. Now read as the user, written by root, in a private temp directory.
- Python runs isolated as root (`-I`); `--phone` is validated strictly; the gate script sets its
  own `PATH`.
- The installer takes `--phone` / `--fingerprint` arguments and the docs use plain `sudo`:
  `sudo -E` handed the caller's whole environment to root. The app's "Copy setup command" uses it.
- **App:** unknown hosts that are denied or ignored are refused without prompting for 30 s
  (approval fatigue); passive biometrics must be confirmed explicitly.
- **Supply chain:** Gradle dependency verification pins all 314 build dependencies by SHA-256;
  the release jobs' images are pinned by digest.
- Documented: never reuse the PAM line in pre-authentication services (`${user}` path traversal),
  and how the public project's self-hosted runner must be configured.

### Smaller release build
- The release APK is shrunk with R8 and resource shrinking: 2.2 MB -> about 110 KB. There are no
  `-keep` rules by design (no reflection or libraries; everything reached from outside is in the
  manifest). Verified on a device with the shrunk, signed build: a full approval (18/18), Deny from
  the notification, the app closing itself, and the listener restarting after an update.
  `mapping.txt` is published with each release to decode stack traces. Debug builds are unchanged.

### Releases
- Tagging `vX.Y.Z` builds a signed release APK in CI and publishes it with a SHA-256 checksum
  (`build-release`, `publish-release`). The signing key lives only in protected, masked CI
  variables; `assembleRelease` without them builds an unsigned, uninstallable APK. The job refuses
  a tag that does not match `versionName`. Setup and the debug-to-release switch (which needs an
  uninstall, and so a new key) are in `docs/RELEASING.md`.

### Host side: cross-platform
- `tools/install.sh` supports Arch, Debian/Ubuntu, Fedora/RHEL and openSUSE families (detected
  from `/etc/os-release`), plus experimental macOS (`/etc/pam.d/sudo_local`) and FreeBSD.
- It inserts one marked block above the first auth rule of sudo's existing stack instead of
  replacing the file, so every distribution's own layout and password path are kept;
  `rollback` removes exactly that block. openSUSE's vendor file is handled.
- pam_rssh comes from the AUR or ports where available, otherwise it is built from tag v1.2.1,
  verified to be commit e8dd046c, with `--locked`, as the user. A too-old distribution Rust
  falls back to a newer side package (Debian 12 `cargo-web`, Ubuntu `cargo-1.NN`) or, with
  consent, a checksum-verified rustup toolchain that is deleted after the build.
- The fingerprint is checked before anything is installed.
- Detects sudoers `Defaults targetpw`/`rootpw` (openSUSE's default), where sudo authenticates as
  root and the phone would never be asked, and prints the one-line override. Never edits sudoers.
- `test` no longer needs pamtester: `tools/pam_check.py` drives libpam directly, against a
  scratch service that only the phone can satisfy.
- `tools/test/e2e.sh` + `tools/test/mock_agent.py`: the full host flow, including a real `sudo`,
  on seven distributions in CI.

## 1.2.4 — 2026-10-14

### Fixed
- After allowing SudoStamp through Do Not Disturb, the setup screen kept saying "Silenced"
  until it was reopened. It now re-checks whenever its window regains focus, not only on resume.

## 1.2.3 — 2026-10-14

### Fixed
- Samsung's One UI has no per-channel "Override Do Not Disturb" switch, so the setup screen's
  Allow link led nowhere useful there. It now opens Do Not Disturb's own settings, where both
  One UI and stock Android list the apps allowed through, and the text says to add SudoStamp.

## 1.2.2 — 2026-10-14

### Fixed
- The approval channel only came into existence with the first request, so its Do Not Disturb
  override could not be granted beforehand, and the setup screen's link to it opened and closed
  at once. Both channels are now created when the app starts.
- The Do Not Disturb check only looked at the channel override, so in total silence or
  alarms-only modes (which no app can break through) the screen said Ready while approvals were
  silent. Those modes are now named and link to Do Not Disturb settings instead.

### Changed — polish
- Onboarding checks for an enrolled strong biometric first: it offers fingerprint enrollment,
  or says plainly that the phone cannot hold a key, instead of a failed "Create key".
- Notifications: the approval reads "Approve sudo? From <host> · tap to approve"
  with its arrival time in the header rather than the text; the listener notice is just "Ready
  to approve sudo"; no redundant large icon; both channels describe themselves in Settings, and
  the approval channel's description says to let it override Do Not Disturb.
- The countdown reads "Denied automatically in N s"; only values (fingerprint, address, host)
  are selectable; "Expired" is announced as expired, not denied, to screen readers.
- Do Not Disturb has its own icon rather than reusing the notification bell.

## 1.2.1 — 2026-10-14

### Fixed
- Approval requests arrived silently, with no pop-up, while Do Not Disturb was on: the system
  intercepted them. The setup screen now detects this ("Silenced by Do Not Disturb") and links
  straight to the switch that lets approvals through; only the user can grant it.
- The approval was auto-grouped under the "listening" notice; each notification now has its
  own group.

## 1.2 — 2026-10-14

### Changed — interface redesign
- New onboarding: what the app does in three steps, one button.
- The setup screen is a live checklist (listener, notifications, battery) with one-tap fixes and
  a single status: *Ready* only when a request can really be approved.
- **Copy setup command**: a ready-to-paste `install.sh stage` line carrying the key's
  fingerprint, so the host pins this key and no other.
- The approval screen shows a countdown ring and "N s left", the requesting host and when it
  asked, and a first-host warning.
- Results are drawn (an animated check or cross) with haptics; a denial or expiry is shown
  instead of silently returning to setup.
- Own header instead of the system title bar; edge to edge with proper insets; content capped at
  a readable width on foldables and in landscape; scrolls on short screens.
- Strings moved to resources (translatable); notifications tinted with the accent; buttons are
  real buttons for screen readers.

### Fixed
- Icons on buttons are centred with their label.

## 1.1 — 2026-10-14

### Security
- Signs only pam_rssh's 32-byte challenge; any other payload (an SSH login blob, an `SSHSIG`
  signature request) is refused without prompting.
- Serves only LAN peers (RFC 1918, link-local, loopback); anything else is dropped before reading.
- Each connection gets 30 s of non-approval time and at most 8 frames, so a slow or chatty client
  cannot hold the listener. The budget counts time the phone spends asleep.
- A request now resolves exactly once: a fingerprint that lands after the timeout is no longer
  reported as "Approved", and a prompt whose request is gone is taken down.
- Detects a key invalidated by a new fingerprint enrollment and offers a reset.
- Flags a request from a host that has never been approved before.
- Hides other apps' overlays over the app (Android 12+); `taskAffinity=""`.
- `install.sh stage` pins the phone's key only after its fingerprint is confirmed.
- `install.sh apply` and `rollback` replace `/etc/pam.d/sudo` atomically.
- Gradle distribution and CI's Android cmdline-tools pinned by SHA-256.

### Fixed
- The 60 s approval timeout held on a sleeping phone; a dozing phone could leave sudo waiting
  far longer. A wake lock is held while (only while) a request is pending.
- "listening" was shown whenever a key existed; it now reflects the bound socket, and binding
  retries instead of stopping the service.
- The listener restarts after a reboot or an app update.
- The address shown prefers Wi-Fi over a cellular address.
- The local-vs-remote PAM gate recognises OpenSSH 9.8+'s `sshd-session`.

### Changed
- Deny directly from the approval notification.
- Icons redrawn from Material Symbols "fingerprint" (Apache-2.0), replacing stock images.
- The host installer is now `tools/install.sh`, configured by `SUDOSTAMP_PHONE`; the device
  tools take the same variable and read the pinned key from `/etc/authorized_keys`.
- Released under the MIT licence.

## 1.0 — 2026-09-15

First working version: Keystore ECDSA P-256 key gated by a fresh strong biometric per signature,
a minimal ssh-agent (`REQUEST_IDENTITIES`, `SIGN_REQUEST`) over TCP for pam_rssh, approval by
notification and BiometricPrompt, staged host installer with rollback.
