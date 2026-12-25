#!/bin/bash
# End-to-end test of the host side on one distribution, as root, in a THROWAWAY container
# (it installs packages, creates a user and rewrites /etc/pam.d/sudo):
#
#   podman run --rm -v "$PWD":/src:ro <image> bash /src/tools/test/e2e.sh
#
# The phone is tools/test/mock_agent.py (a software key, loopback only), so this proves
# everything except the biometric itself: install.sh on this distribution's packages and
# PAM layout, pam_rssh built from source and loaded, and a real `sudo`:
#
#   1. stage  -> pam_rssh installed, key pinned only after the fingerprint matched
#   2. test   -> the scratch service authenticates through the phone; a denial fails
#   3. apply  -> sudo succeeds with NO password while the phone approves
#   4. phone denies -> sudo falls through to the password, which still works
#   5. rollback -> the stack is byte-identical to before; the phone is no longer asked
#   6-10. one-command setup, the single-file installer, a key-swapping man in the middle,
#         migration from 1.2, an IPv6 address
#   11. what must NOT work: a relay that passes pairing through unchanged, a phone that
#       stalls (sudo must not hang), a phone with the wrong key, no phone at all, a hostile
#       --phone value, a gate whose success must not count as authentication, a damaged
#       block that rollback must refuse to "fix"
#   12b-12i. the desktop (docs/DESKTOP.md): the probe's datagrams (valid, with sudo's pid and
#       command), a symlink in the user's runtime directory reaching nothing of root's, a missing
#       or wrong or stuck socket changing nothing and costing under the 500 ms cap, the pause flag (and
#       never read as root), the hook after pam_rssh changing no result, an older block updated
#   12k-12l. a second, tailnet address: LAN first, never two prompts, the shared 4 s, setup --tailnet
#   13. doctor, also as JSON and without root; 15. setup --json against the mock phone
#
# Exit 0 only if every step behaved. CI runs this for each supported family.
set -uo pipefail

PASS=0; FAIL=0
pass() { printf '  \033[32mPASS\033[0m %s\n' "$*"; PASS=$((PASS+1)); }
fail() { printf '  \033[31mFAIL\033[0m %s\n' "$*"; FAIL=$((FAIL+1)); }
step() { printf '\n=== %s ===\n' "$*"; }
# Returns 1 on a failure (nothing here runs under -e), so `check ... || <show why>` works.
check() { local name="$1"; shift; if "$@"; then pass "$name"; else fail "$name"; return 1; fi; }
# Byte comparison with coreutils only: minimal images lack diffutils (cmp, diff), and a
# missing cmp once read as "the stack changed" on Fedora.

U=tester
PW='correct horse battery staple'
PORT=7777
W=/w

step "setup: $( . /etc/os-release; echo "$PRETTY_NAME")"
# SUDOSTAMP_SRC: the checkout (CI points it at $CI_PROJECT_DIR). Copied, so the test never
# writes into it.
rm -rf "$W"; cp -a "${SUDOSTAMP_SRC:-/src}" "$W"
. /etc/os-release
case " ${ID:-} ${ID_LIKE:-} " in
  *" arch "*)
    # -Syu, not -Sy: a synced database over a stale image is a partial upgrade (openssl moves).
    pacman -Syu --noconfirm --needed sudo python python-cryptography procps-ng >/dev/null ;;
  *" debian "*|*" ubuntu "*)
    apt-get update -q >/dev/null
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends sudo python3 python3-cryptography procps passwd >/dev/null ;;
  *" fedora "*|*" rhel "*)
    # util-linux: the test switches users with `su`, which Fedora 45's container image dropped.
    dnf install -y -q sudo python3 python3-cryptography procps-ng shadow-utils util-linux >/dev/null ;;
  *suse*)
    zypper -q --non-interactive install -y sudo python3 python3-cryptography procps shadow >/dev/null ;;
esac
command -v sudo >/dev/null || { echo "sudo did not install"; exit 1; }

useradd -m "$U" 2>/dev/null
echo "$U:$PW" | chpasswd
# A sudoers rule for the user alone, so the test does not depend on each distribution's
# wheel/sudo group conventions. -k and no cached credentials: every sudo below authenticates.
echo "$U ALL=(ALL) ALL" > /etc/sudoers.d/90-sudostamp-test
echo "Defaults:$U timestamp_timeout=0" >> /etc/sudoers.d/90-sudostamp-test
chmod 0440 /etc/sudoers.d/90-sudostamp-test

TARGET=/etc/pam.d/sudo
# What the sudo stack is right now, as one comparable line: openSUSE may have no /etc file at all
# (the vendor file applies), and a `cp` of a missing file would silently compare stale copies.
stack_state() { if [ -f "$TARGET" ]; then cksum < "$TARGET"; else echo absent; fi; }
before="$(mktemp)"
if [ -f "$TARGET" ]; then cp "$TARGET" "$before"; had_target=1; else had_target=0; fi

echo approve > /tmp/mode
python3 "$W/tools/test/mock_agent.py" --port "$PORT" --pubkey-out /tmp/mock.pub --mode-file /tmp/mode \
  > /tmp/mock.log 2>&1 &
for _ in $(seq 1 50); do [ -s /tmp/mock.pub ] && break; sleep 0.1; done
FP="$(ssh-keygen -lf /tmp/mock.pub 2>/dev/null | awk '{print $2}')"
# ssh-keygen may not be installed yet; stage installs it. Compute the fingerprint in Python.
[ -n "$FP" ] || FP="$(python3 -c '
import base64,hashlib,sys
b=base64.b64decode(open("/tmp/mock.pub").read().split()[1])
print("SHA256:"+base64.b64encode(hashlib.sha256(b).digest()).decode().rstrip("="))')"
echo "  mock phone on 127.0.0.1:$PORT, key $FP"

# ALLOW_RUSTUP: distributions whose own Rust is too old take the throwaway-toolchain path,
# which is then tested too.
export SUDOSTAMP_PHONE="127.0.0.1:$PORT" SUDOSTAMP_USER="$U" SUDOSTAMP_ALLOW_RUSTUP=1
I="$W/tools/install.sh"

# sudo as the test user, the way a person types it: -k (no cached credentials), the
# password (if any is asked for) from stdin.
as_user_sudo() { su "$U" -c "sudo -k; printf '%s\n' \"$1\" | sudo -S -p '' true" >/dev/null 2>&1; }

step "0. a hostile phone cannot pin a second key"
# A phone that hides an extra (ed25519) key behind a newline in its key comment. pam_rssh
# accepts any key type in the pinned file, so a pinned extra line would let its holder
# approve this user's sudo. stage must pin exactly the one key the fingerprint names.
EVIL_PUB="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl evil"
echo approve > /tmp/mode-evil
python3 "$W/tools/test/mock_agent.py" --port 7778 --pubkey-out /tmp/evil.pub --mode-file /tmp/mode-evil \
  --comment "$(printf 'phone\n%s' "$EVIL_PUB")" > /tmp/evil.log 2>&1 &
EVIL_PID=$!
for _ in $(seq 1 50); do [ -s /tmp/evil.pub ] && break; sleep 0.1; done
# The fingerprint path (pairing never reads the comment at all): the fingerprint of the
# phone's real key matches, which is exactly where the old installer pinned both lines.
EVIL_FP="$(python3 -c '
import base64,hashlib
b=base64.b64decode(open("/tmp/evil.pub").read().split()[1])
print("SHA256:"+base64.b64encode(hashlib.sha256(b).digest()).decode().rstrip("="))')"
bash "$W/tools/install.sh" stage --phone 127.0.0.1:7778 --fingerprint "$EVIL_FP" >/tmp/stage-evil.log 2>&1
check "only one key is pinned, and not the smuggled one" \
  bash -c "[ \"\$(wc -l < /etc/authorized_keys/$U.keys)\" = 1 ] && ! grep -q evil /etc/authorized_keys/$U.keys"
kill "$EVIL_PID" 2>/dev/null
rm -f "/etc/authorized_keys/$U.keys"

step "1. stage"
SUDOSTAMP_FINGERPRINT="SHA256:wrong" bash "$I" stage >/tmp/stage-wrong.log 2>&1
check "a wrong fingerprint is refused and nothing is pinned" \
  bash -c "grep -q 'fingerprint mismatch' /tmp/stage-wrong.log && [ ! -f /etc/authorized_keys/$U.keys ]"
# Arguments, the documented form (the environment form is covered by the steps below).
bash "$I" stage --phone "127.0.0.1:$PORT" --fingerprint "$FP" 2>&1 | tee /tmp/stage.log | grep -vE '^\s*$'
check "stage exits cleanly (no shell errors)" bash -c "! grep -qE 'unbound variable|command not found|syntax error' /tmp/stage.log"
check "the key is pinned, root-owned" bash -c "[ \"\$(stat -c %U /etc/authorized_keys/$U.keys)\" = root ]"
check "pam_rssh is installed" bash -c "bash '$I' status | grep -q 'pam_rssh        : /'"

# openSUSE's default `Defaults targetpw` makes sudo authenticate as root, which bypasses the
# phone entirely. The installer must SAY so (it never edits sudoers), and the documented
# one-line override must make SudoStamp work.
# Only the files that exist: grep exits 2 for a missing one even on a match, and under
# pipefail so does `cat a b | grep`. Both silently skipped this block on openSUSE.
sudoers_files="$(ls /etc/sudoers /usr/etc/sudoers 2>/dev/null)"
# shellcheck disable=SC2086
if [ -n "$sudoers_files" ] && grep -hqE '^[[:space:]]*Defaults[[:space:]][^#]*targetpw' $sudoers_files; then
  check "stage warns that sudo authenticates as root here" grep -q "TARGET's (root's) password" /tmp/stage.log
  echo "Defaults:$U !targetpw, !rootpw, !runaspw" > /etc/sudoers.d/50-sudostamp
  chmod 0440 /etc/sudoers.d/50-sudostamp
  # -f our file: a whole `visudo -c` fails on openSUSE regardless, because its vendor
# /usr/etc/sudoers is mode 0444 rather than 0440.
check "the documented override is accepted by visudo" visudo -c -q -f /etc/sudoers.d/50-sudostamp
  check "status no longer reports root authentication" bash -c "bash '$I' status | grep -q 'sudo auth as    : the invoking user'"
fi

step "2. test (scratch service; sudo untouched)"
check "the scratch service authenticates through the phone" bash "$I" test
check "the sudo stack is untouched by stage and test" \
  bash -c "if [ $had_target = 1 ]; then [ \"\$(cksum < '$before')\" = \"\$(cksum < '$TARGET')\" ]; else [ ! -f '$TARGET' ]; fi"
echo deny > /tmp/mode
check "the scratch service FAILS when the phone denies" \
  bash -c "! python3 '$W/tools/pam_check.py' sudostamp-test '$U'"
echo approve > /tmp/mode

step "3. apply"
bash "$I" apply 2>&1 | tail -3
check "sudo succeeds with NO password while the phone approves" as_user_sudo ""
check "the phone was asked" grep -q "sign: approved" /tmp/mock.log

step "4. the phone denies"
echo deny > /tmp/mode
check "sudo without the password fails" \
  bash -c "! su $U -c \"sudo -k; sudo -S -p '' true </dev/null\" >/dev/null 2>&1"
check "sudo WITH the password still works (fallback intact)" as_user_sudo "$PW"
echo approve > /tmp/mode

step "5. rollback"
bash "$I" rollback 2>&1 | tail -2
check "the stack is back exactly as it was" \
  bash -c "if [ $had_target = 1 ]; then [ \"\$(cksum < '$before')\" = \"\$(cksum < '$TARGET')\" ]; else [ ! -f '$TARGET' ]; fi"
check "sudo no longer asks the phone (needs the password)" \
  bash -c "! su $U -c \"sudo -k; sudo -S -p '' true </dev/null\" >/dev/null 2>&1"
check "the password works after rollback" as_user_sudo "$PW"

# ------------------------------------------------------------- the one-command setup
# A fresh mock phone per run: pairing allows one exchange per arming, like the app.
pairing_phone() {   # $1 = port; writes /tmp/p$1.pub and, once paired, /tmp/p$1.code
  rm -f "/tmp/p$1.code"
  python3 "$W/tools/test/mock_agent.py" --port "$1" --pubkey-out "/tmp/p$1.pub" --mode-file /tmp/mode \
    --code-file "/tmp/p$1.code" "${@:2}" > "/tmp/p$1.log" 2>&1 &
  for _ in $(seq 1 300); do [ -s "/tmp/p$1.pub" ] && break; sleep 0.1; done
}
# The person: waits for the phone to show a code, then types it (and answers yes, if asked).
type_code_from() { for _ in $(seq 1 600); do [ -s "$1" ] && break; sleep 0.1; done; cat "$1"; echo yes; }

step "6. setup: pair + install + test + apply, one command"
pairing_phone 7781
# Exactly as the README says to run it: executed directly, not via `bash`. (Running it
# through bash everywhere once hid that the file had lost its executable bit.)
type_code_from /tmp/p7781.code | "$I" setup --phone 127.0.0.1:7781 > /tmp/setup1.log 2>&1
check "setup succeeds" grep -q "Done. Every sudo now asks your phone first" /tmp/setup1.log
check "the paired phone's key is the one pinned" \
  bash -c "[ \"\$(awk '{print \$2}' /etc/authorized_keys/$U.keys)\" = \"\$(awk '{print \$2}' /tmp/p7781.pub)\" ]"
check "sudo succeeds with NO password via the paired phone" as_user_sudo ""
# The mock sends what an emulator would: a software chain under a root that is nobody's.
check "setup says the key is not hardware-attested, and goes on" grep -q "Key NOT hardware-attested (the chain does not end at a Google" /tmp/setup1.log
check "status shows it" bash -c "bash '$I' status 2>&1 | grep -q 'key attestation : Key NOT hardware-attested'"
check "the record sits beside the key, root-owned, and the key file is still one line" \
  bash -c "[ \"\$(stat -c '%u %a' /etc/authorized_keys/$U.attestation)\" = '0 644' ] && [ \"\$(wc -l < /etc/authorized_keys/$U.keys)\" = 1 ]"
check "exactly one SudoStamp block" bash -c "[ \"\$(grep -c '^# >>> SudoStamp >>>' '$TARGET')\" = 1 ]"

step "7. setup again (a new phone), from the single-file download: still one block"
# What users actually download: dist/sudostamp-setup.sh, built from this tree.
"$W/scripts/bundle-host.sh" > /dev/null
pairing_phone 7782
type_code_from /tmp/p7782.code | bash "$W/dist/sudostamp-setup.sh" --phone 127.0.0.1:7782 > /tmp/setup2.log 2>&1
check "the single-file installer runs setup by default" grep -q "Done. Every sudo now asks your phone first" /tmp/setup2.log
check "and leaves nothing behind in /tmp" bash -c "! ls -d /tmp/sudostamp-setup.* >/dev/null 2>&1"
check "re-running setup leaves exactly one block" bash -c "[ \"\$(grep -c '^# >>> SudoStamp >>>' '$TARGET')\" = 1 ]"
check "and the block points at the new phone" grep -q "ssh_agent_addr=127.0.0.1:7782" "$TARGET"
check "sudo works via the new phone" as_user_sudo ""
check "no backups or scratch services left in the PAM directory" \
  bash -c "! ls /etc/pam.d/sudo.bak-* /etc/pam.d/sudostamp-test >/dev/null 2>&1"
check "the backups are in /var/lib/sudostamp/backups, root-only" \
  bash -c "ls /var/lib/sudostamp/backups/sudo.bak-* >/dev/null 2>&1 && [ \"\$(stat -c %a /var/lib/sudostamp/backups)\" = 700 ]"
check "the probe guards pam_rssh" grep -q "pam_exec.so quiet /usr/local/sbin/sudostamp-probe phone=127.0.0.1:7782 keys=/etc/authorized_keys" "$TARGET"

# The phone's address is held by something that accepts and never answers (another device
# after a DHCP change, or someone squatting). pam_rssh has no timeout; the probe must keep sudo
# from hanging, and the password must still work -- within seconds, not minutes.
echo stall > /tmp/mode
t0=$(date +%s)
check "a stalling phone does not hang sudo: the password works" timeout 60 bash -c "$(declare -f as_user_sudo); U=$U; as_user_sudo '$PW'"
check "and it took seconds, not the minute" bash -c "[ \$(( \$(date +%s) - $t0 )) -lt 30 ]"
echo foreign > /tmp/mode
before_signs=$(grep -c "^sign:" /tmp/p7782.log)
check "a phone with a key nobody pinned: the password works" timeout 60 bash -c "$(declare -f as_user_sudo); U=$U; as_user_sudo '$PW'"
check "and without the password sudo fails" \
  bash -c "! timeout 60 su $U -c \"sudo -k; sudo -S -p '' true </dev/null\" >/dev/null 2>&1"
check "and that phone was never asked to sign" bash -c "[ \"\$(grep -c '^sign:' /tmp/p7782.log)\" = '$before_signs' ]"
echo approve > /tmp/mode
pkill -f -- "--port 7782 " 2>/dev/null; sleep 0.5
t0=$(date +%s)
check "no phone at all: the password works, quickly" timeout 60 bash -c "$(declare -f as_user_sudo); U=$U; as_user_sudo '$PW'"
check "and it took seconds" bash -c "[ \$(( \$(date +%s) - $t0 )) -lt 20 ]"

step "8. a man in the middle cannot pin its key"
pairing_phone 7783
# The attacker answers at the address setup dials (7784) and pairs with the real phone (7783)
# behind its back; the person types the code their REAL phone shows.
python3 "$W/tools/test/mock_agent.py" --port 7784 --pubkey-out /tmp/mitm.pub --mode-file /tmp/mode \
  --mitm-to 127.0.0.1:7783 > /tmp/mitm.log 2>&1 &
for _ in $(seq 1 50); do [ -s /tmp/mitm.pub ] && break; sleep 0.1; done
cp /etc/authorized_keys/$U.keys /tmp/keys.before
cp "$TARGET" /tmp/pam.before
type_code_from /tmp/p7783.code | bash "$I" setup --phone 127.0.0.1:7784 > /tmp/setup-mitm.log 2>&1
check "setup refuses" bash -c "! grep -q 'Done.' /tmp/setup-mitm.log && grep -q 'NOTHING was pinned' /tmp/setup-mitm.log"
check "the pinned key and the PAM stack are unchanged" \
  bash -c "[ \"\$(cksum < /tmp/keys.before)\" = \"\$(cksum < /etc/authorized_keys/$U.keys)\" ] && [ \"\$(cksum < /tmp/pam.before)\" = \"\$(cksum < '$TARGET')\" ]"
check "the attacker's key is nowhere" bash -c "! grep -qF \"\$(awk '{print \$2}' /tmp/mitm.pub)\" /etc/authorized_keys/$U.keys"

step "8b. a relay that passes pairing through unchanged cannot pin its address"
# Answering discovery first and relaying every byte, untouched, to the real phone: the codes
# would match, and the relay's address would go into sudo's configuration for good. The phone
# reports the address it was dialled on; it is not the relay's.
pairing_phone 7787
python3 "$W/tools/test/mock_agent.py" --port 7786 --relay-to 127.0.0.1:7787 > /tmp/relay.log 2>&1 &
for _ in $(seq 1 50); do grep -q "relay on" /tmp/relay.log 2>/dev/null && break; sleep 0.1; done
state0="$(stack_state)"
type_code_from /tmp/p7787.code | bash "$I" setup --phone 127.0.0.1:7786 > /tmp/setup-relay.log 2>&1
check "setup refuses: something answered in the phone's place" \
  bash -c "! grep -q 'Done.' /tmp/setup-relay.log && grep -q 'answered in the phone' /tmp/setup-relay.log"
check "the PAM stack is unchanged and never names the relay" \
  bash -c "[ '$state0' = \"\$($(declare -f stack_state); TARGET='$TARGET'; stack_state)\" ] && ! grep -qs 7786 '$TARGET'"

step "8c. --require-attestation refuses a phone that cannot prove its key is in hardware"
pairing_phone 7788
cp /etc/authorized_keys/$U.keys /tmp/keys.before
cp /etc/authorized_keys/$U.attestation /tmp/attest.before
state0="$(stack_state)"
type_code_from /tmp/p7788.code | bash "$I" setup --phone 127.0.0.1:7788 --require-attestation > /tmp/setup-req.log 2>&1
check "setup refuses" bash -c "! grep -q 'Done.' /tmp/setup-req.log && grep -q 'NOT pinned (--require-attestation)' /tmp/setup-req.log"
check "the key, its attestation record and the PAM stack are unchanged" \
  bash -c "[ \"\$(cksum < /tmp/keys.before)\" = \"\$(cksum < /etc/authorized_keys/$U.keys)\" ] && [ \"\$(cksum < /tmp/attest.before)\" = \"\$(cksum < /etc/authorized_keys/$U.attestation)\" ] && [ '$state0' = \"\$($(declare -f stack_state); TARGET='$TARGET'; stack_state)\" ]"
check "the refused phone's key is nowhere" bash -c "! grep -qF \"\$(awk '{print \$2}' /tmp/p7788.pub)\" /etc/authorized_keys/$U.keys"
check "the phone was asked for its attestation only after pair-done" \
  bash -c "[ \"\$(grep -n 'pairing: done' /tmp/p7788.log | cut -d: -f1)\" -lt \"\$(grep -n 'attest: software chain sent' /tmp/p7788.log | cut -d: -f1)\" ]"

step "8d. a phone of the app before 1.5 (no attestation extension) still pairs"
pairing_phone 7789 --attest none
type_code_from /tmp/p7789.code | bash "$I" setup --phone 127.0.0.1:7789 > /tmp/setup-old.log 2>&1
check "setup goes on, saying why there is no attestation" \
  bash -c "grep -q 'Done. Every sudo now asks your phone first' /tmp/setup-old.log && grep -q 'app is older than 1.5' /tmp/setup-old.log"
check "status shows that, for the key pinned now (not the previous one)" \
  bash -c "bash '$I' status 2>&1 | grep -q 'key attestation : Key NOT hardware-attested (the phone sent no attestation'"
check "a key pinned without pairing drops the record" \
  bash -c "bash '$I' stage --phone 127.0.0.1:7789 --key \"\$(cat /tmp/p7789.pub)\" >/dev/null 2>&1; [ ! -e /etc/authorized_keys/$U.attestation ] && bash '$I' status 2>&1 | grep -q 'key attestation : not attested (paired before 1.5'"

step "9. an older whole-file SudoStamp is migrated"
bash "$I" rollback > /dev/null 2>&1
if [ -f "$TARGET" ]; then
  # What the old installer left: a timestamped backup of the original, and a stack with
  # pam_rssh lines but no markers.
  cp "$TARGET" "$TARGET.bak-20260101T000000Z"
  { head -1 "$TARGET"; echo "auth sufficient pam_rssh.so ssh_agent_addr=127.0.0.1:7781 auth_key_file=/etc/authorized_keys/\${user}.keys"; tail -n +2 "$TARGET"; } > /tmp/legacy
  cp /tmp/legacy "$TARGET"
  pairing_phone 7785
  type_code_from /tmp/p7785.code | bash "$I" setup --phone 127.0.0.1:7785 > /tmp/setup-legacy.log 2>&1
  check "setup migrates it" grep -q "Done." /tmp/setup-legacy.log
  check "one block, no unmarked pam_rssh lines left" \
    bash -c "[ \"\$(grep -c pam_rssh '$TARGET')\" = 1 ] && grep -q '^# >>> SudoStamp >>>' '$TARGET'"
  check "sudo works via the phone" as_user_sudo ""
  echo deny > /tmp/mode
  check "and the password still works when the phone denies" as_user_sudo "$PW"
  echo approve > /tmp/mode
fi

step "10. an IPv6 phone address (stable across DHCP changes) works through pam_rssh"
if python3 -c 'import socket; s=socket.socket(socket.AF_INET6); s.bind(("::1",0))' 2>/dev/null; then
  pairing_phone 7791 --host ::1
  type_code_from /tmp/p7791.code | "$I" setup --phone "[::1]:7791" > /tmp/setup-v6.log 2>&1
  check "setup accepts a bracketed IPv6 address" grep -q "Done. Every sudo now asks your phone first" /tmp/setup-v6.log
  check "the PAM line carries the IPv6 literal" grep -qF "ssh_agent_addr=[::1]:7791" "$TARGET"
  check "and so does the probe, in a form PAM does not mangle" grep -qF "sudostamp-probe phone=[::1]:7791 keys=" "$TARGET"
  check "pam_rssh dials it: sudo works with NO password" as_user_sudo ""
  echo deny > /tmp/mode
  check "and the password still works when that phone denies" as_user_sudo "$PW"
  echo approve > /tmp/mode
else
  echo "  (no IPv6 loopback in this container: skipped)"
fi

step "11. what must not work"
# A --phone value with a second line is a second PAM rule. It must be refused before anything.
state0="$(stack_state)"
bash "$I" stage --phone "$(printf '127.0.0.1:7777 x\nauth sufficient pam_permit.so\n127.0.0.1:7777')" >/tmp/evil-phone.log 2>&1
check "a --phone value with a hidden PAM rule is refused" \
  bash -c "grep -q 'must be an address and port' /tmp/evil-phone.log && [ '$state0' = \"\$($(declare -f stack_state); TARGET='$TARGET'; stack_state)\" ]"
bash "$I" stage --phone "phone.example:7777" >/tmp/name-phone.log 2>&1
check "a host name is refused (pam_rssh could never dial it)" grep -q 'must be an address and port' /tmp/name-phone.log

# The gate's control flags: its success must not count as authentication. With 1.3's
# [success=ok default=1], a stack of gate + failing `sufficient` modules and nothing required
# below AUTHENTICATED. (pam_fprintd is not in these images; pam_deny stands in for every check.)
GC="$(sed -n "s/^GATE_CONTROL='\(.*\)'\$/\1/p" "$I")"
TRUE_BIN="$(ls /usr/bin/true /bin/true 2>/dev/null | head -1)"
for form in new old; do
  [ $form = new ] && ctl="$GC" || ctl='[success=ok default=1]'
  { echo "#%PAM-1.0"; echo "auth $ctl pam_exec.so quiet $TRUE_BIN"; echo "auth sufficient pam_deny.so"
    echo "auth sufficient pam_deny.so"; echo "account required pam_permit.so"; } > /etc/pam.d/sudostamp-gatecheck
  if python3 "$W/tools/pam_check.py" sudostamp-gatecheck "$U" >/dev/null 2>&1; then echo "$form: authenticated"; else echo "$form: refused"; fi
done > /tmp/gate.log
rm -f /etc/pam.d/sudostamp-gatecheck
check "the installer's gate flags do not authenticate when every check fails" grep -qx "new: refused" /tmp/gate.log
check "(and 1.3's did -- the test can tell the difference)" grep -qx "old: authenticated" /tmp/gate.log

# Rollback with a BEGIN marker and no END would have dropped every line after it -- the
# whole auth stack, password included. It must refuse and change nothing.
BEGIN_LINE="$(sed -n 's/^BEGIN_MARK="\(.*\)"$/\1/p' "$I")"
# Needs a sudo stack carrying a block; set one up if an earlier step left none.
if ! grep -qsF '# >>> SudoStamp >>>' "$TARGET"; then
  pairing_phone 7792
  type_code_from /tmp/p7792.code | bash "$I" setup --phone 127.0.0.1:7792 > /tmp/setup-rb.log 2>&1
fi
cp "$TARGET" /tmp/pam.good
{ head -1 /tmp/pam.good; echo "$BEGIN_LINE"; tail -n +2 /tmp/pam.good | grep -vF '# >>> SudoStamp >>>' | grep -vF '# <<< SudoStamp <<<'; } > "$TARGET"
cp "$TARGET" /tmp/pam.broken
bash "$I" rollback >/tmp/rollback-broken.log 2>&1
if grep -qF "SudoStamp: copied from the vendor file" /tmp/pam.good; then
  # openSUSE: the whole file is our copy of the vendor stack, so rollback deletes it and the
  # vendor file applies again, exactly -- markers or not, nothing of the user's is lost.
  check "rollback of our own vendor copy removes it, whatever its markers" \
    bash -c "[ ! -f '$TARGET' ] && { [ -f /usr/lib/pam.d/sudo ] || [ -f /usr/etc/pam.d/sudo ]; }"
else
  check "rollback refuses a block with no end marker, and changes nothing" \
    bash -c "grep -q 'damaged SudoStamp markers' /tmp/rollback-broken.log && [ \"\$(cksum < /tmp/pam.broken)\" = \"\$(cksum < '$TARGET')\" ]"
fi
cp /tmp/pam.good "$TARGET"

# ------------------------------------------------- the timeouts patch, doctor, uninstall
MARK=/var/lib/sudostamp/pam_rssh.built
PATCH="$W/tools/patches/pam_rssh-timeouts.patch"
PINNED="$(sed -n 's/^PATCH_SHA256="\(.*\)"$/\1/p' "$I")"

step "12. pam_rssh's timeouts: pinned, recorded, and rebuilt on old installs"
check "the pinned patch hash is the patch file's" \
  bash -c "[ \"\$(sha256sum < '$PATCH' | awk '{print \$1}')\" = '$PINNED' ]"
check "the build is recorded and status says patched" \
  bash -c "[ -s $MARK ] && bash '$I' status | grep -q 'patched (timeouts)'"
check "the single-file installer carries the same patch, byte for byte" \
  bash -c "[ \"\$(sed -n '/^cat > .*patches\\/pam_rssh-timeouts.patch/,/^SUDOSTAMP_BUNDLE_EOF\$/p' '$W/dist/sudostamp-setup.sh' | sed '1d;\$d' | sha256sum | awk '{print \$1}')\" = '$PINNED' ]"
MOD="$(sed -n 's/^module=//p' $MARK)"
rm -f "$MARK"                          # what a 1.4 install looks like: a module and no record
check "status calls an unrecorded module unpatched" bash -c "bash '$I' status | grep -q 'NOT patched'"
mod_sum="$(cksum < "$MOD")"
KEYLINE="$(cat "/etc/authorized_keys/$U.keys")"

# A patch that differs from the pinned hash must stop the build before anything is installed.
rm -rf /w2; cp -a "$W" /w2
echo "# tampered" >> /w2/tools/patches/pam_rssh-timeouts.patch
bash /w2/tools/install.sh stage --phone 127.0.0.1:7777 --key "$KEYLINE" > /tmp/stage-tamper.log 2>&1
check "a patch that does not match its pinned hash is refused" grep -q "does not match its pinned SHA-256" /tmp/stage-tamper.log
check "and the module and the record are untouched" bash -c "[ ! -e $MARK ] && [ \"\$(cksum < '$MOD')\" = '$mod_sum' ]"
# A patch with the right hash that does not apply (its context is wrong): same.
rm -rf /w3; cp -a "$W" /w3
sed -i 's/^ static NET_RETRY_CNT: u32 = 3;/ static NET_RETRY_CNT: u32 = 9;/' /w3/tools/patches/pam_rssh-timeouts.patch
BAD_SHA="$(sha256sum < /w3/tools/patches/pam_rssh-timeouts.patch | awk '{print $1}')"
sed -i "s/^PATCH_SHA256=.*/PATCH_SHA256=\"$BAD_SHA\"/" /w3/tools/install.sh
bash /w3/tools/install.sh stage --phone 127.0.0.1:7777 --key "$KEYLINE" > /tmp/stage-noapply.log 2>&1
check "a pinned patch that does not apply is refused" grep -q "does not apply to pam_rssh" /tmp/stage-noapply.log
check "(and the test patch really differs from the real one)" bash -c "[ '$BAD_SHA' != '$PINNED' ]"
rm -rf /w2 /w3

# The real one: stage rebuilds the unrecorded module with the timeouts.
bash "$I" stage --phone 127.0.0.1:7777 --key "$KEYLINE" > /tmp/stage-rebuild.log 2>&1
check "stage rebuilds a module that has no timeouts record" \
  bash -c "[ -s $MARK ] && bash '$I' status | grep -q 'patched (timeouts)' && grep -q 'timeouts patch applied' /tmp/stage-rebuild.log"

# The reason for all of it: a phone that answers the probe (so it passes the 4 s check) and
# then never answers the SIGN_REQUEST. Without a timeout in pam_rssh, sudo waits forever. The
# module's limit is 75 s (the phone's own approval window is 60 s), so the password must come
# up after about that long: not at once (the probe did not skip the phone) and not much later.
pairing_phone 7795
type_code_from /tmp/p7795.code | bash "$I" setup --phone 127.0.0.1:7795 > /tmp/setup-sstall.log 2>&1
check "setup for the stall test" grep -q "Done. Every sudo now asks your phone first" /tmp/setup-sstall.log
echo signstall > /tmp/mode
t0=$(date +%s)
check "a phone that stalls the signature: sudo falls back to the password" \
  timeout 150 bash -c "$(declare -f as_user_sudo); U=$U; as_user_sudo '$PW'"
el=$(( $(date +%s) - t0 ))
check "that phone really was asked to sign, and never answered" grep -q "^sign: stalled" /tmp/p7795.log
check "pam_rssh gave up after its timeout (${el}s: at least 70, under 90)" bash -c "[ $el -ge 70 ] && [ $el -lt 90 ]"
echo approve > /tmp/mode
pkill -f -- "--port 7795 " 2>/dev/null; sleep 0.5

# ------------------------------------------------------- desktop events and the pause flag
# docs/DESKTOP.md. The probe tells the user's desktop app what sudo is doing (a datagram on
# /run/user/<uid>/sudostamp/events.sock), and honours a pause flag in the same directory. Both are
# courtesies: every way for them to fail must leave sudo exactly as it was, and neither may be
# done as root, because the directory belongs to the user.
step "12b. desktop events and the pause flag"
chmod -R a+rX "$W"
UID_T="$(id -u "$U")"; GID_T="$(id -g "$U")"
EVD="/run/user/$UID_T/sudostamp"
EVLOG=/tmp/ev.log
EVPHONE="127.0.0.1:7811"
as_u() { setpriv --reuid="$UID_T" --regid="$GID_T" --init-groups -- "$@"; }
# What logind makes at login: the user's runtime directory. The app makes the subdirectory.
mkdir -p "/run/user/$UID_T"; chown "$UID_T:$GID_T" "/run/user/$UID_T"; chmod 0700 "/run/user/$UID_T"
as_u mkdir -p -m 0700 "$EVD"
: > /tmp/ev.pid; chown "$UID_T" /tmp/ev.pid
: > "$EVLOG"; chmod 0666 "$EVLOG"
printf '%s\n' "$PW" > /tmp/e2e.pw; : > /tmp/e2e.empty; chmod 0644 /tmp/e2e.pw /tmp/e2e.empty

echo approve > /tmp/mode
pairing_phone 7811
type_code_from /tmp/p7811.code | bash "$I" setup --phone "$EVPHONE" > /tmp/setup-ev.log 2>&1
check "setup for the events test" grep -q "Done. Every sudo now asks your phone first" /tmp/setup-ev.log
check "the block has the hook after pam_rssh, with controls that cannot change the result" \
  grep -qF "auth       [success=ignore ignore=ignore default=ignore]  pam_exec.so quiet /usr/local/sbin/sudostamp-probe after phone=$EVPHONE keys=/etc/authorized_keys" "$TARGET"
check "and it is the line right after pam_rssh" bash -c "grep -A1 pam_rssh '$TARGET' | grep -q ' after phone='"

ev_reset() { : > "$EVLOG"; }
ev_wait() { local _; for _ in $(seq 1 30); do [ "$(grep -c . "$EVLOG")" -ge "$1" ] && break; sleep 0.1; done; sleep 0.3; }
# sudo as the test user running `echo <marker>`: $1 = file holding what is typed at a password
# prompt; sudo's pid is left in /tmp/ev.pid (the shell exec's into sudo, so $$ is sudo's pid).
sudo_marker() {
  timeout 120 su "$U" -c "sudo -k; echo \$\$ > /tmp/ev.pid; exec sudo -S -p '' echo $2 < $1" >/dev/null 2>&1
}
ev_is() { python3 "$W/tools/test/check_event.py" "$EVLOG" "$@"; }
ph_calls() { grep -c '^identities:' /tmp/p7811.log; }
LISTENER=""
start_listener() {
  setpriv --reuid="$UID_T" --regid="$GID_T" --init-groups -- \
    python3 -I "$W/tools/test/event_sink.py" log "$EVD/events.sock" "$EVLOG" > /tmp/ev.sink.out 2>&1 &
  LISTENER=$!
  for _ in $(seq 1 50); do [ -S "$EVD/events.sock" ] && break; sleep 0.1; done
}
stop_listener() { [ -n "$LISTENER" ] && { kill "$LISTENER" 2>/dev/null; wait "$LISTENER" 2>/dev/null; }; LISTENER=""; as_u rm -rf "$EVD/events.sock"; }
# Make $EVD/paused what $1 (run as the user, in that directory) says, after clearing it.
flag() { as_u sh -c "cd '$EVD' && rm -rf paused && $1"; }

step "12c. the desktop is told what sudo does, with the command (a)"
start_listener
ev_reset
sudo_marker /tmp/e2e.empty m-approve; rc=$?
ev_wait 1
check "approve: sudo ran with no password" test "$rc" = 0
SUDO_PID="$(cat /tmp/ev.pid)"
check "approve: one asking datagram, valid, with sudo's own pid, its command and the phone" \
  ev_is --events asking --pid "$SUDO_PID" --command "echo m-approve" --phone "$EVPHONE"
echo deny > /tmp/mode; ev_reset
sudo_marker /tmp/e2e.pw m-deny; rc=$?
ev_wait 2
SUDO_PID="$(cat /tmp/ev.pid)"
check "deny: the password works" test "$rc" = 0
check "deny: asking, then not-approved, both from that sudo" \
  ev_is --events asking,not-approved --pid "$SUDO_PID" --command "echo m-deny" --phone "$EVPHONE"
echo foreign > /tmp/mode; ev_reset
sudo_marker /tmp/e2e.pw m-foreign; rc=$?
ev_wait 2
check "a phone with a key nobody pinned: the password works" test "$rc" = 0
check "and the desktop hears skipped (wrong-key), then not-approved" \
  ev_is --events skipped,not-approved --reason wrong-key --pid "$(cat /tmp/ev.pid)"
echo approve > /tmp/mode

# What the probe does with hostile or huge command lines. The parent of the probe is a shell whose
# argv[0] is the text under test (pam_exec's parent is sudo, whose argv the user chose).
craft() {   # $1 = the parent's argv[0]; leaves the one datagram in $EVLOG
  ev_reset
  PAM_USER="$U" PAM_TTY=/dev/pts/9 bash -c 'exec -a "$0" bash -c "sh /usr/local/sbin/sudostamp-probe phone=$EVPHONE keys=/etc/authorized_keys; exit \$?"' "$1"
  ev_wait 1
}
export EVPHONE
craft "$(printf 'evil\001\033[31m\177 a\nb')"
check "control characters in the command line become '?'" ev_is --events asking --command "$(printf 'evil??[31m? a?b')"
craft "$(python3 -c 'print("x" * 3000)')"
check "a 3000-character command line is cut to exactly 512 characters, in one datagram" ev_is --events asking --command-len 512-512
craft "$(python3 -c 'print("\U0001d11e" * 600)')"
check "four-byte characters (over 2 KB of UTF-8) still make one datagram of at most 2048 bytes, valid JSON, command shortened not dropped" \
  ev_is --events asking --command-len 100-512

step "12d. nothing the user does with that directory reaches a root socket (b)"
# A root-owned datagram socket, mode 0600, standing in for journald's or any daemon's.
python3 "$W/tools/test/event_sink.py" log /tmp/rootsock /tmp/rootsock.log 600 > /tmp/rootsock.out 2>&1 &
ROOTSINK=$!
for _ in $(seq 1 50); do [ -S /tmp/rootsock ] && break; sleep 0.1; done
python3 -c 'import socket; s=socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); s.sendto(b"root-control", "/tmp/rootsock")'
sleep 0.3
check "control: a datagram sent AS ROOT reaches that socket (a root sender would have been fooled)" grep -q root-control /tmp/rootsock.log
# The probe as a ROOT caller would run it (pam_check, su, polkit, pam_exec's seteuid): sudo's own
# pam_exec runs it as the user, which is the easy case. Root must drop before touching the path.
root_probe() {
  PAM_USER="$U" sh /usr/local/sbin/sudostamp-probe ${1:+"$1"} "phone=$EVPHONE" keys=/etc/authorized_keys </dev/null >/dev/null 2>&1
}
user_cannot_send() {
  ! as_u python3 -c 'import socket; s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); s.sendto(b"user", "/tmp/rootsock")' 2>/dev/null
}
check "control: the test user cannot send to it" user_cannot_send
: > /tmp/rootsock.log
stop_listener
as_u ln -s /tmp/rootsock "$EVD/events.sock"
sudo_marker /tmp/e2e.empty s-approve; rc=$?
echo deny > /tmp/mode
sudo_marker /tmp/e2e.pw s-deny; rc2=$?
echo approve > /tmp/mode
sleep 0.5
check "with events.sock a symlink to the root socket, sudo behaves as before" test "$rc$rc2" = 00
check "and the root socket received NOTHING from the probe or its hook" bash -c "[ ! -s /tmp/rootsock.log ]"
# The same, with the probe running AS ROOT, which is where the drop to the user matters.
check "run as root, the probe still passes (phone approves)" root_probe
check "run as root, the hook too" root_probe after
sleep 0.5
check "and the root socket still received NOTHING: root sent nothing, the user's drop cannot write there" bash -c "[ ! -s /tmp/rootsock.log ]"
kill "$ROOTSINK" 2>/dev/null; wait "$ROOTSINK" 2>/dev/null; rm -f /tmp/rootsock /tmp/rootsock.log
as_u rm -f "$EVD/events.sock"

step "12e. a desktop that is missing, wrong or stuck changes nothing, and stays under its cap (c)"
variant() {   # $1 = what is at events.sock. sudo's outcomes must be exactly today's
  echo approve > /tmp/mode
  sudo_marker /tmp/e2e.empty v-ok; rc=$?
  check "$1: approve: sudo runs with no password" test "$rc" = 0
  echo deny > /tmp/mode
  sudo_marker /tmp/e2e.empty v-nopw; rc=$?
  check "$1: deny: no password, no sudo" test "$rc" != 0
  sudo_marker /tmp/e2e.pw v-pw; rc=$?
  check "$1: deny: the password works" test "$rc" = 0
  echo foreign > /tmp/mode
  sudo_marker /tmp/e2e.pw v-foreign; rc=$?
  check "$1: another phone's key: the password works" test "$rc" = 0
  echo approve > /tmp/mode
}
# Median-free and noise-proof: the fastest of 9 runs of the probe, in milliseconds. $1 = a mode word
# (check = today's bare phone check) or nothing (the new default).
probe_ms() {
  PAM_USER="$U" python3 - "${1:-}" <<'PY'
import os, subprocess, sys, time
mode = [sys.argv[1]] if sys.argv[1] else []
# PROBE_AS / PROBE_GID: run it as the user, which is how sudo's pam_exec runs it (else as root).
who = {"user": int(os.environ["PROBE_AS"]), "group": int(os.environ["PROBE_GID"])} if os.environ.get("PROBE_AS") else {}
best = 1e9
for _ in range(9):
    t = time.monotonic()
    subprocess.run(["sh", "/usr/local/sbin/sudostamp-probe"] + mode + [
        "phone=" + os.environ["EVPHONE"], "keys=/etc/authorized_keys"],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **who)
    best = min(best, time.monotonic() - t)
print(int(best * 1000))
PY
}
BASE_MS="$(probe_ms check)"
echo "  the bare phone check takes ${BASE_MS} ms here"
timed() {   # $1 = state name
  local ms; ms="$(probe_ms)"
  # The cap the probe enforces (two helpers, each killed at 250 ms), not a speed target: a loaded
  # CI runner takes 100+ ms only to start python, a desktop about 20 ms in all.
  check "$1: the probe takes $((ms - BASE_MS)) ms more than the bare phone check (cap 500)" test $((ms - BASE_MS)) -lt 500
}
as_u rm -rf "$EVD/events.sock"
variant "no socket at all"; timed "no socket at all"
PROBE_AS="$UID_T" PROBE_GID="$GID_T" timed "no socket at all, run as the user (how sudo runs it)"
as_u sh -c ": > '$EVD/events.sock'"
variant "a regular file"; timed "a regular file"
as_u rm -f "$EVD/events.sock"; as_u mkdir "$EVD/events.sock"
variant "a directory"; timed "a directory"
as_u rm -rf "$EVD/events.sock"; as_u mkfifo "$EVD/events.sock"
variant "a FIFO"; timed "a FIFO"
as_u rm -f "$EVD/events.sock"
setpriv --reuid="$UID_T" --regid="$GID_T" --init-groups -- python3 -c '
import socket, sys, time
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.bind(sys.argv[1]); s.listen(1)
print("ready", flush=True); time.sleep(600)' "$EVD/events.sock" > /tmp/ev.stream.out 2>&1 &
STREAM=$!
for _ in $(seq 1 50); do [ -S "$EVD/events.sock" ] && break; sleep 0.1; done
variant "a stream socket (the wrong type)"; timed "a stream socket"
kill "$STREAM" 2>/dev/null; wait "$STREAM" 2>/dev/null; as_u rm -f "$EVD/events.sock"
setpriv --reuid="$UID_T" --regid="$GID_T" --init-groups -- python3 -I "$W/tools/test/event_sink.py" full "$EVD/events.sock" > /tmp/ev.full.out 2>&1 &
FULL=$!
for _ in $(seq 1 50); do grep -q ready /tmp/ev.full.out 2>/dev/null && break; sleep 0.1; done
variant "a datagram socket nobody reads (its queue is full)"; timed "a full datagram socket"
PROBE_AS="$UID_T" PROBE_GID="$GID_T" timed "a full datagram socket, run as the user (how sudo runs it)"
# The probe's own exit status, mode by mode, with the stuck socket still in place: identical to the
# bare check's, for a phone that offers the key, one that does not, and none.
rc_of() { PAM_USER="$U" sh /usr/local/sbin/sudostamp-probe ${1:+"$1"} "phone=$2" keys=/etc/authorized_keys </dev/null >/dev/null 2>&1; echo $?; }
for st in approve foreign; do
  echo "$st" > /tmp/mode
  check "probe exit status, phone state '$st': the same as the bare check's" test "$(rc_of "" "$EVPHONE")" = "$(rc_of check "$EVPHONE")"
done
echo approve > /tmp/mode
check "probe exit status, no phone: the same as the bare check's (and not 0)" \
  bash -c "$(declare -f rc_of); U=$U; [ \"\$(rc_of '' 127.0.0.1:7899)\" = \"\$(rc_of check 127.0.0.1:7899)\" ] && [ \"\$(rc_of '' 127.0.0.1:7899)\" != 0 ]"
kill "$FULL" 2>/dev/null; wait "$FULL" 2>/dev/null; as_u rm -f "$EVD/events.sock"

step "12f. the pause flag (d)"
start_listener
expect_paused() {   # $1 = name. The phone is not dialled, sudo asks for the password, the desktop is told
  local n0 rc
  n0="$(ph_calls)"; ev_reset
  sudo_marker /tmp/e2e.empty p-nopw; rc=$?
  check "$1: no password, no sudo (it went to the password)" test "$rc" != 0
  sudo_marker /tmp/e2e.pw p-pw; rc=$?
  check "$1: the password works" test "$rc" = 0
  check "$1: the phone saw NO connection" test "$(ph_calls)" = "$n0"
  ev_wait 4
  check "$1: the desktop heard skipped (paused), not-approved, twice" ev_is --events skipped,not-approved,skipped,not-approved --reason paused
}
expect_not_paused() {   # $1 = name. The phone is asked as normal
  local n0 rc
  n0="$(ph_calls)"; ev_reset
  sudo_marker /tmp/e2e.empty q-ok; rc=$?
  # Not what this section tests: the phone check running out of its 4 s on a loaded runner
  # ("skipped away"; the phone WAS dialled). It made openSUSE fail once (pipeline 3076895489). One
  # more try then; a "skipped paused" is the bug this looks for, and still fails at once.
  if [ "$rc" != 0 ]; then
    ev_wait 2
    if grep -q '"reason": *"away"' "$EVLOG" && ! grep -q '"reason": *"paused"' "$EVLOG"; then
      echo "    (the phone check timed out on this runner: trying once more)"
      n0="$(ph_calls)"; ev_reset
      sudo_marker /tmp/e2e.empty q-ok; rc=$?
    fi
  fi
  check "$1: not paused: sudo ran with no password (the phone approved)" test "$rc" = 0
  check "$1: the phone was asked" test "$(ph_calls)" -gt "$n0"
  ev_wait 1
  check "$1: the desktop heard asking" ev_is --events asking
}
flag ': > paused'
expect_paused "an empty flag"
n0="$(ph_calls)"
check "run as root (it must drop first), an empty flag pauses too: exit 1" bash -c "$(declare -f root_probe); U=$U; EVPHONE=$EVPHONE; ! root_probe"
check "and root did not dial the phone either" test "$(ph_calls)" = "$n0"
flag "echo $(( $(date +%s) + 3600 )) > paused"
expect_paused "a time an hour from now"
flag 'echo > paused'
expect_paused "a flag holding only a newline"
flag 'echo 1000000000 > paused'
expect_not_paused "a time in the past"
flag 'echo yes > paused'
expect_not_paused "garbage"
flag 'echo 99999999999999999999999999999999999999 > paused'
expect_not_paused "a number too long to be a time"
flag ':'
expect_not_paused "no flag"
flag 'mkdir paused'
expect_not_paused "a directory"
flag 'mkfifo paused'
expect_not_paused "a FIFO (it must not hold sudo either)"
# Never read as root: a flag that is a symlink to a root-only file. Were root to open it, the
# (empty) file would pause everything; the user cannot, so it is not paused.
: > /tmp/rootflag; chmod 0600 /tmp/rootflag
flag 'ln -s /tmp/rootflag paused'
expect_not_paused "a symlink to a file only root can read"
check "(the user really cannot read it)" bash -c "! setpriv --reuid=$UID_T --regid=$GID_T --init-groups -- cat /tmp/rootflag 2>/dev/null"
check "(as root: the probe does not read it either: not paused, the phone is dialled, exit 0)" root_probe
# ...whereas one the user can read is the user's own business: followed as the user.
: > "$EVD/target"; chown "$UID_T" "$EVD/target"
flag 'ln -s target paused'
expect_paused "a symlink to the user's own empty file"
# Pausing for a while ends by itself.
flag "echo $(( $(date +%s) + 25 )) > paused"
n0="$(ph_calls)"
sudo_marker /tmp/e2e.pw t-pw; rc=$?
check "paused for 25 s: the password works and the phone is not dialled" bash -c "[ $rc = 0 ] && [ \"\$(grep -c '^identities:' /tmp/p7811.log)\" = '$n0' ]"
sleep 26
expect_not_paused "after the time has passed"
flag ':'

step "12g. the hook after pam_rssh can never change a result (e)"
# The scratch stacks below use the installer's own control flags and the real probe in `after`
# mode. pam_check.py answers every prompt with an empty password: only a module that needs no
# input (here: pam_permit) can say yes.
AC="$(sed -n "s/^AFTER_CONTROL='\(.*\)'\$/\1/p" "$I")"
hook_stack() {   # $1 = line before the hook, $2 = the hook's control, $3 = line after; prints granted|refused
  { echo "#%PAM-1.0"; echo "auth $1"; echo "auth $2 pam_exec.so quiet /usr/local/sbin/sudostamp-probe after phone=$EVPHONE keys=/etc/authorized_keys"
    echo "auth $3"; echo "account required pam_permit.so"; } > /etc/pam.d/sudostamp-hookcheck
  if python3 "$W/tools/pam_check.py" sudostamp-hookcheck "$U" >/dev/null 2>&1; then echo granted; else echo refused; fi
}
check "a hook after a failing module cannot grant: the stack still refuses" test "$(hook_stack 'sufficient pam_deny.so' "$AC" 'required pam_deny.so')" = refused
check "a hook after a granting module cannot take it back" test "$(hook_stack 'required pam_permit.so' "$AC" 'sufficient pam_permit.so')" = granted
check "(the hook line itself succeeds: exit 0)" bash -c "PAM_USER=$U sh /usr/local/sbin/sudostamp-probe after phone=$EVPHONE keys=/etc/authorized_keys"
{ echo "#%PAM-1.0"; echo "auth required pam_permit.so"
  echo "auth $AC pam_exec.so quiet /usr/local/sbin/sudostamp-probe after bogus"
  echo "account required pam_permit.so"; } > /etc/pam.d/sudostamp-hookcheck
check "a hook that FAILS (bad arguments, exit 1) after a granting module changes nothing" \
  bash -c "python3 '$W/tools/pam_check.py' sudostamp-hookcheck '$U' >/dev/null 2>&1"
# The test can tell: a hook whose control were [success=done] WOULD authenticate.
check "(and a hook with a granting control would: the check can fail)" test "$(hook_stack 'sufficient pam_deny.so' '[success=done default=ignore]' 'required pam_deny.so')" = granted
rm -f /etc/pam.d/sudostamp-hookcheck

step "12h. an older block is reported, and apply brings it up to date"
cp "$TARGET" /tmp/pam.cur
grep -v ' after phone=' /tmp/pam.cur > "$TARGET"       # what 1.5 wrote
check "status says the block is from an older version" bash -c "bash '$I' status | grep -q 'block from an older version'"
bash "$I" doctor > /tmp/doctor-old.log 2>&1; rc=$?
check "doctor says so too: a WARN with the apply command, exit 2 (not a FAIL)" \
  bash -c "[ $rc = 2 ] && grep -q 'WARN.*PAM block: written by an older version' /tmp/doctor-old.log && grep -q 'fix: sudo .* apply' /tmp/doctor-old.log"
bash "$I" apply --phone "$EVPHONE" > /tmp/apply-new.log 2>&1
check "apply writes the hook back, and the block is exactly what a fresh install writes" bash -c "[ \"\$(cksum < /tmp/pam.cur)\" = \"\$(cksum < '$TARGET')\" ]"
check "still exactly one block" bash -c "[ \"\$(grep -c '^# >>> SudoStamp >>>' '$TARGET')\" = 1 ]"
check "sudo works via the phone" as_user_sudo ""

step "12j. agents: sudostamp ask (docs/AGENTS-SUDO.md)"
# The agent's way to root: readiness first, one approval per run (sudo -k), the script's hash, the
# agent and the reason in sudo's command line, the script itself only on stdin, checked by the
# root runner before anything runs. And never a password prompt nobody is there to answer.
ask_u() { su "$U" -c "cd /tmp && SUDOSTAMP_AGENT=e2e timeout 200 python3 -I '$W/tools/ask.py' $1"; }
signs() { grep -c '^sign: approved' /tmp/p7811.log; }
ids() { grep -c '^identities:' /tmp/p7811.log; }
check "the runner is installed, root-owned, mode 0755" \
  bash -c "[ \"\$(stat -c '%U %a' /usr/local/sbin/sudostamp-run)\" = 'root 755' ]"
echo approve > /tmp/mode
# On failure, what ask said: CI keeps only this log.
said() { echo "    rc=$rc stdout=$(printf %q "$1")"; sed 's/^/    | /' "$2" 2>/dev/null | tail -8; }
out="$(ask_u "--why 'e2e: who am I' -- id -u" 2>/tmp/ask1.err)"; rc=$?
check "approve: the command runs as root, and stdout is exactly its output (sudo's cue went to stderr)" \
  bash -c "[ $rc = 0 ] && [ '$out' = 0 ]" || said "$out" /tmp/ask1.err
SHA1="$(printf 'exec id -u\n' | sha256sum | cut -d' ' -f1)"
check "the phone was told what it is for: sudo -k, the runner, the script's hash, the agent, the reason" \
  grep -qF "context: sudo -k -- /usr/local/sbin/sudostamp-run $SHA1 e2e -- e2e: who am I" /tmp/p7811.log
check "root kept a copy of what it ran (0600, with who asked and why)" \
  bash -c "f=\$(ls /var/lib/sudostamp/runs/*-e2e-${SHA1:0:12}.sh) && [ \"\$(stat -c '%U %a' \$f)\" = 'root 600' ] && grep -qx '# why: e2e: who am I' \$f && grep -qx 'exec id -u' \$f"
printf 'echo from-stdin\nexit 3\n' > /tmp/ask-script; chmod 0644 /tmp/ask-script
ask_u "--json --why 'e2e: a script on stdin' --script - < /tmp/ask-script" > /tmp/ask2.json 2>/tmp/ask2.err; rc=$?
cat > /tmp/ask-json-check.py <<'PY'
import json, sys
d = json.load(open("/tmp/ask2.json"))
ok = (d["exit"], d["ok"], d["stage"], d["stdout"]) == (3, False, "run", "from-stdin\n") and len(d["sha256"]) == 64
sys.exit(0 if ok else 1)
PY
check "--json, a script on stdin: its exit status and output, in one object" \
  bash -c "[ $rc = 3 ] && python3 /tmp/ask-json-check.py" || said "$(cat /tmp/ask2.json)" /tmp/ask2.err
check "--check says ready" ask_u "--check"
echo deny > /tmp/mode; rm -f /tmp/ask-denied; s0=$(date +%s)
ask_u "--why 'e2e: denied' -- touch /tmp/ask-denied" >/dev/null 2>/tmp/ask3.err; rc=$?
check "deny: exit 77, nothing ran, and no password prompt held it (under 30 s)" \
  bash -c "[ $rc = 77 ] && [ ! -e /tmp/ask-denied ] && [ \$(( \$(date +%s) - $s0 )) -lt 30 ]"
echo foreign > /tmp/mode; i0=$(ids); g0=$(grep -c '^sign:' /tmp/p7811.log)
ask_u "--why 'e2e: wrong key' -- touch /tmp/ask-denied" >/dev/null 2>/tmp/ask4.err; rc=$?
check "a phone with another key: exit 75, the reason says so, and no approval was asked for" \
  bash -c "[ $rc = 75 ] && grep -q \"did not answer with $U's key\" /tmp/ask4.err && [ \$(grep -c '^sign:' /tmp/p7811.log) = $g0 ] && [ ! -e /tmp/ask-denied ]"
echo approve > /tmp/mode; i0=$(ids)
flag ': > paused'
ask_u "--why 'e2e: paused' -- touch /tmp/ask-denied" >/dev/null 2>/tmp/ask5.err; rc=$?
i1=$(ids)
check "paused: exit 75, says paused, and the phone was not even dialled" \
  bash -c "[ $rc = 75 ] && grep -q paused /tmp/ask5.err && [ $i1 = $i0 ] && [ ! -e /tmp/ask-denied ]"
flag 'true'
echo slow > /tmp/mode; rm -f /tmp/ask-late
ask_u "--approval-timeout 3 --why 'e2e: late' -- touch /tmp/ask-late" >/dev/null 2>/tmp/ask6.err; rc=$?
sleep 10   # the phone approves at 8 s: sudo starts the runner after ask has given up
LATE="$(printf 'exec touch /tmp/ask-late\n' | sha256sum | cut -c1-12)"
check "an approval that lands after ask gave up (exit 77) runs nothing: the runner finds no script" \
  bash -c "[ $rc = 77 ] && [ ! -e /tmp/ask-late ] && ! ls /var/lib/sudostamp/runs/ | grep -q $LATE"
echo approve > /tmp/mode; s0=$(date +%s)
ask_u "--timeout 3 --why 'e2e: stopped' -- sleep 41" >/dev/null 2>/tmp/ask7.err; rc=$?
sleep 2
check "--timeout: exit 124, and the root script is stopped too" \
  bash -c "[ $rc = 124 ] && ! pgrep -f 'slee[p] 41' >/dev/null && [ \$(( \$(date +%s) - $s0 )) -lt 25 ]" || said "" /tmp/ask7.err
pkill -f 'sleep 41' 2>/dev/null
echo nocontext > /tmp/mode
check "a phone older than 1.6 (refuses the description): sudo through the phone still works" as_user_sudo ""
echo approve > /tmp/mode
# The runner on its own, as root: it refuses before running anything.
R=/usr/local/sbin/sudostamp-run
printf 'touch /tmp/run-ran\n' > /tmp/run.sh; RS="$(sha256sum < /tmp/run.sh | cut -d' ' -f1)"
printf 'touch /tmp/run-ran\n# changed after the approval\n' | "$R" "$RS" e2e -- tampered >/dev/null 2>/tmp/run1.err; rc=$?
check "runner: a script that does not match the approved hash: exit 65, refused, nothing ran" \
  bash -c "[ $rc = 65 ] && grep -q 'does not match' /tmp/run1.err && ! grep -q 'run: approved ' /tmp/run1.err && [ ! -e /tmp/run-ran ]"
head -c 1048577 /dev/zero | "$R" "$(head -c 1048577 /dev/zero | sha256sum | cut -d' ' -f1)" e2e -- big >/dev/null 2>&1; rc=$?
check "runner: over 1 MiB: exit 65" test "$rc" = 65
"$R" "$RS" 'Bad Agent' -- x < /tmp/run.sh >/dev/null 2>&1; rc=$?
check "runner: a bad agent name, or no reason: exit 64, nothing ran" bash -c "[ $rc = 64 ] && ! '$R' '$RS' e2e -- < /tmp/run.sh >/dev/null 2>&1 && [ ! -e /tmp/run-ran ]"
"$R" "$RS" e2e -- 'the real one' < /tmp/run.sh >/dev/null 2>&1; rc=$?
check "runner: the matching script runs" bash -c "[ $rc = 0 ] && [ -e /tmp/run-ran ]"
python3 -I "$W/tools/ask.py" --why x -- true >/dev/null 2>&1; rc=$?
check "ask as root refuses (exit 64): it is for a user asking for root" test "$rc" = 64
# Audit fixes (1.6 review): each is a hole that was found, so each has its test.
c0=$(grep -c '^context:' /tmp/p7811.log)
check "an ordinary sudo sends the phone no description (a command line can hold a password)" \
  bash -c "as_user_sudo() { su $U -c \"sudo -k; sudo -S -p '' true </dev/null\" >/dev/null 2>&1; }; as_user_sudo; [ \$(grep -c '^context:' /tmp/p7811.log) = $c0 ]"
echo "$U ALL=(ALL) NOPASSWD: /usr/local/sbin/sudostamp-run" > /etc/sudoers.d/91-nopasswd; chmod 0440 /etc/sudoers.d/91-nopasswd
ask_u "--why 'e2e: nopasswd' -- touch /tmp/ask-nopw" >/dev/null 2>/tmp/ask8.err; rc=$?
rm -f /etc/sudoers.d/91-nopasswd
check "a NOPASSWD rule for the runner: exit 75, says why, nothing ran (it would have run unasked)" \
  bash -c "[ $rc = 75 ] && grep -q NOPASSWD /tmp/ask8.err && [ ! -e /tmp/ask-nopw ]" || said "" /tmp/ask8.err
# The same rule with listpw=always (which made `sudo -n -l` look like "a password is required").
printf '%s\nDefaults:%s listpw=always\n' "$U ALL=(ALL) NOPASSWD: /usr/local/sbin/sudostamp-run" "$U" > /etc/sudoers.d/91-nopasswd
chmod 0440 /etc/sudoers.d/91-nopasswd
ask_u "--why 'e2e: nopasswd listpw' -- touch /tmp/ask-nopw" >/dev/null 2>/tmp/ask8b.err; rc=$?
rm -f /etc/sudoers.d/91-nopasswd
check "and with listpw=always too (no listing trick): exit 75, nothing ran" \
  bash -c "[ $rc = 75 ] && [ ! -e /tmp/ask-nopw ]" || said "" /tmp/ask8b.err
# A NOPASSWD rule for some other command is not the runner's: ask must still ask (and run).
echo "$U ALL=(ALL) NOPASSWD: /bin/ls" > /etc/sudoers.d/91-nopasswd; chmod 0440 /etc/sudoers.d/91-nopasswd
echo approve > /tmp/mode
out="$(ask_u "--why 'e2e: unrelated nopasswd' -- id -u" 2>/tmp/ask8c.err)"; rc=$?
rm -f /etc/sudoers.d/91-nopasswd
check "a NOPASSWD rule for another command changes nothing: asked, approved, ran" \
  bash -c "[ $rc = 0 ] && [ '$out' = 0 ]" || said "$out" /tmp/ask8c.err
ask_u "--why \"\$(printf 'bad\\377byte')\" -- touch /tmp/ask-nopw" >/dev/null 2>/tmp/ask9.err; rc=$?
check "a reason that is not UTF-8: exit 64 before anything is asked" bash -c "[ $rc = 64 ] && [ ! -e /tmp/ask-nopw ]" || said "" /tmp/ask9.err
rm -f /tmp/run-ran
"$R" "$RS" e2e -- "$(printf 'fine\342\200\256 evil')" < /tmp/run.sh >/dev/null 2>&1; rc=$?
check "runner: a reason with a bidi override is refused (exit 64), nothing ran" bash -c "[ $rc = 64 ] && [ ! -e /tmp/run-ran ]"
check "through pkexec (no SUDO_USER, PKEXEC_UID set) the installer knows the user" \
  bash -c "env -u SUDO_USER -u SUDOSTAMP_USER PKEXEC_UID=$UID_T bash '$I' doctor --json 2>/dev/null | grep -q '\"user: $U\"'"
check "and a PKEXEC_UID of 0 is not taken" \
  bash -c "env -u SUDO_USER -u SUDOSTAMP_USER PKEXEC_UID=0 bash '$I' doctor --json 2>/dev/null | grep -q '\"id\":\"user\",\"status\":\"warn\"'"
rm -f /tmp/ask-nopw
rm -f /tmp/run.sh /tmp/run-ran /tmp/ask-script /tmp/ask-denied /tmp/ask*.json /tmp/ask-json-check.py

step "12k. a second, tailnet address: LAN first, and at most one of them ever asks"
# Real libpam, real sudo. The block is the installer's own; two mock phones stand in for the phone's two
# addresses, each with its own key (both pinned) and its own log, so it shows which one was asked. This
# container cannot hold a 100.64/10 address, so after `apply` that address, and nothing else in
# the block, is replaced by a second loopback one.
LANP="127.0.0.1:7831"; TSP="127.0.0.2:7832"; TSA="100.64.0.10:7777"
echo approve > /tmp/mode-lan; echo approve > /tmp/mode-ts
lan_phone() { python3 "$W/tools/test/mock_agent.py" --port 7831 --pubkey-out /tmp/lan.pub --mode-file /tmp/mode-lan >> /tmp/lan.log 2>&1 & }
ts_phone() { python3 "$W/tools/test/mock_agent.py" --host 127.0.0.2 --port 7832 --pubkey-out /tmp/ts.pub --mode-file /tmp/mode-ts >> /tmp/ts.log 2>&1 & }
lan_phone; ts_phone
for _ in $(seq 1 100); do [ -s /tmp/lan.pub ] && [ -s /tmp/ts.pub ] && break; sleep 0.1; done
cp "$TARGET" /tmp/pam.one; cp "/etc/authorized_keys/$U.keys" /tmp/keys.one
sed 's/ [^ ]*$/ sudostamp/' /tmp/lan.pub /tmp/ts.pub > "/etc/authorized_keys/$U.keys"

state0="$(stack_state)"
refusals=0
for c in stage test apply; do
  for bad in 192.0.2.9:7777 100.128.0.1:7777 '[fd00::1]:7777' "$(printf '%s\nauth sufficient pam_permit.so' "$TSA")" ''; do
    bash "$I" $c --phone "$LANP" --tailnet-phone "$bad" > /tmp/ts-bad.log 2>&1; rc=$?
    [ "$rc" = 2 ] && grep -q -- '--tailnet-phone must be' /tmp/ts-bad.log && refusals=$((refusals+1))
  done
done
check "stage, test and apply refuse a --tailnet-phone outside Tailscale's ranges: exit 2" test "$refusals" = 15
rm -rf /w4; cp -a "$W" /w4
sed -i 's/^OS="$(uname -s)"$/OS=FreeBSD/' /w4/tools/install.sh
refusals=0
for c in stage test apply; do
  bash /w4/tools/install.sh $c --phone "$LANP" --tailnet-phone "$TSA" > /tmp/ts-bsd.log 2>&1; rc=$?
  [ "$rc" = 2 ] && grep -q 'cannot skip a line' /tmp/ts-bsd.log && refusals=$((refusals+1))
done
check "on OpenPAM all three refuse it: exit 2, saying why" test "$refusals" = 3
check "and nothing of that touched the stack" test "$state0" = "$(stack_state)"

bash "$I" apply --phone "$LANP" --tailnet-phone "$TSA" > /tmp/apply-ts.log 2>&1; rc=$?
check "apply writes LAN, then tailnet, then the hook once" bash -c "[ $rc = 0 ] && [ \"\$(sed -n '/^# >>> SudoStamp/,/^# <<< SudoStamp/p' '$TARGET' | grep -oE 'probe (first |after )?phone=[^ ]*|ssh_agent_addr=[^ ]*' | tr '\n' ' ')\" = 'probe first phone=$LANP ssh_agent_addr=$LANP probe phone=$TSA ssh_agent_addr=$TSA probe after phone=$LANP ' ]"
cp "$TARGET" /tmp/pam.two
env -u SUDOSTAMP_PHONE bash "$I" apply > /tmp/apply-ts2.log 2>&1
check "apply with no address keeps both: the same file" bash -c "[ \"\$(cksum < /tmp/pam.two)\" = \"\$(cksum < '$TARGET')\" ]"
bash "$I" doctor > /tmp/doctor-ts.log 2>&1
check "doctor: the block is current, and it says which address answers" \
  bash -c "grep -q 'OK.*PAM block: present in .*, current, intact' /tmp/doctor-ts.log && grep -q 'OK.*phone: $LANP answers .*; $TSA, over the tailnet, does not now' /tmp/doctor-ts.log"
bash "$I" rollback > /tmp/rollback-ts.log 2>&1
check "rollback takes both paths out: the stack is what it was before SudoStamp" \
  bash -c "if [ $had_target = 1 ]; then [ \"\$(cksum < '$before')\" = \"\$(cksum < '$TARGET')\" ]; else [ ! -f '$TARGET' ]; fi"
bash "$I" apply --phone "$LANP" --tailnet-phone "$TSA" > /tmp/apply-ts.log 2>&1
swap() { sed "s/$TSA/$TSP/" /tmp/pam.two > /tmp/pam.swapped; cat /tmp/pam.swapped > "$TARGET"; }
swap
check "(the test's own swap changed the tailnet address and nothing else)" \
  bash -c "sed 's/$TSP/$TSA/' '$TARGET' | cksum | grep -qxF \"\$(cksum < /tmp/pam.two)\" && [ \"\$(grep -c '$TSP' '$TARGET')\" = 2 ]"

nopw_fails() { ! su "$U" -c "sudo -k; sudo -S -p '' true </dev/null" >/dev/null 2>&1; }
cnt() { local n; n="$(grep -c "^$1" "$2")"; echo "$n"; }
# "checked" counts key listings: the probe asks for one and, when it passes, pam_rssh for another. So an
# address that was asked once shows 2/1, one that was skipped 1/0, one never dialled 0/0.
counts() { echo "LAN $(cnt identities: /tmp/lan.log) checked/$(cnt sign: /tmp/lan.log) asked, tailnet $(cnt identities: /tmp/ts.log)/$(cnt sign: /tmp/ts.log)"; }
fresh() { : > /tmp/lan.log; : > /tmp/ts.log; ev_reset; }

# (a)
fresh; sudo_marker /tmp/e2e.empty ts-a; rc=$?; ev_wait 1
echo "    (a) rc=$rc: $(counts)"
check "(a) the LAN address approves: sudo runs, the tailnet address was never dialled" \
  test "$rc:$(counts)" = "0:LAN 2 checked/1 asked, tailnet 0/0"
check "(a) the desktop heard one asking" ev_is --events asking --phone "$LANP"
# (b) The tailnet phone would say yes, so a second prompt would show as sudo running.
echo deny > /tmp/mode-lan
fresh; nopw_fails; rc=$?
echo "    (b) refused=$rc: $(counts)"
check "(b) denied on the LAN: no password, no sudo, and NOT asked again over the tailnet" \
  test "$rc:$(counts)" = "0:LAN 2 checked/1 asked, tailnet 0/0"
fresh; sudo_marker /tmp/e2e.pw ts-b; rc=$?; ev_wait 2
echo "    (b) with the password rc=$rc: $(counts)"
check "(b) and the password works, the tailnet still never dialled" \
  test "$rc:$(counts)" = "0:LAN 2 checked/1 asked, tailnet 0/0"
check "(b) the desktop heard asking, then not-approved" ev_is --events asking,not-approved
# (c) dead in three ways: another key there, silent, and nothing there at all.
for how in foreign stall gone; do
  echo "$how" > /tmp/mode-lan
  [ "$how" = gone ] && { pkill -f -- "--port 7831 " 2>/dev/null; sleep 0.5; }
  fresh; sudo_marker /tmp/e2e.empty "ts-c-$how"; rc=$?; ev_wait 1
  echo "    (c) LAN $how: rc=$rc: $(counts)"
  check "(c) LAN $how, the tailnet address approves: sudo runs with no password" \
    bash -c "[ $rc = 0 ] && ! grep -q '^sign:' /tmp/lan.log && [ \"\$(grep -c '^sign: approved' /tmp/ts.log)\" = 1 ]"
  check "(c) LAN $how: the desktop heard one asking, for the tailnet address, and no skip" ev_is --events asking --phone "$TSP"
done
check "(c) sudostamp ask --check says ready through the tailnet address" ask_u "--check"
echo deny > /tmp/mode-ts
fresh; nopw_fails; rc=$?
check "(c) denied over the tailnet: no password, no sudo" test "$rc:$(cnt sign: /tmp/ts.log)" = 0:1
check "(c) and the password works" as_user_sudo "$PW"
# (d) Both accept and never answer, the slowest a dead phone can be. Each mock logs how long it was
# held: the probes' whole wait, without the time a loaded machine takes to start their processes.
echo stall > /tmp/mode-lan; echo stall > /tmp/mode-ts
: > /tmp/lan.pub; lan_phone; for _ in $(seq 1 100); do [ -s /tmp/lan.pub ] && break; sleep 0.1; done
fresh; t0=$(date +%s%N)
sudo_marker /tmp/e2e.pw ts-d; rc=$?
wall=$(( ($(date +%s%N) - t0) / 1000000 )); ev_wait 2
held="$(sed -n 's/^stall: released after \(.*\) s$/\1/p' /tmp/lan.log /tmp/ts.log | tr '\n' ' ')"
echo "    (d) rc=$rc, phone held for ${held}s, the whole sudo $wall ms"
check "(d) both dead: the password works" test "$rc" = 0
# 0.15 s over: closing the sockets is the processes' exit, after the budget has ended.
check "(d) the two waits are 1.5 s and 2.5 s, 4 s together" python3 -c '
import sys
a, b = (float(x) for x in sys.argv[1:])
sys.exit(not (1.4 < a < 1.65 and 2.4 < b < 2.65 and a + b < 4.15))' $held
check "(d) the desktop heard one skipped (away), then not-approved" ev_is --events skipped,not-approved --reason away
ask_u "--check" > /tmp/ask-ts.log 2>&1; rc=$?
check "(d) sudostamp ask --check: exit 75, naming both addresses" bash -c "[ $rc = 75 ] && grep -q '$LANP or $TSP' /tmp/ask-ts.log"
echo approve > /tmp/mode-lan; echo approve > /tmp/mode-ts
flag ': > paused'
fresh; sudo_marker /tmp/e2e.pw ts-p; rc=$?; ev_wait 2
check "paused: the password works, neither address was dialled" test "$rc:$(counts)" = "0:LAN 0 checked/0 asked, tailnet 0/0"
check "paused: the desktop heard it once" ev_is --events skipped,not-approved --reason paused
flag ':'
# (e) No tailnet address: today's block and today's results, with a second phone there that would say yes.
sed 's/ [^ ]*$/ sudostamp/' /tmp/lan.pub /tmp/ts.pub > "/etc/authorized_keys/$U.keys"
bash "$I" apply --phone "$LANP" > /tmp/apply-lan.log 2>&1
check "(e) apply --phone alone writes the LAN-only block: 5 lines, the one setup wrote but for the address" \
  bash -c "[ \"\$(sed 's/$EVPHONE/$LANP/g' /tmp/pam.one | cksum)\" = \"\$(cksum < '$TARGET')\" ] && [ \"\$(sed -n '/^# >>> SudoStamp/,/^# <<< SudoStamp/p' '$TARGET' | grep -c .)\" = 5 ]"
fresh; as_user_sudo ""; rc=$?
echo deny > /tmp/mode-lan; nopw_fails; rc2=$?; as_user_sudo "$PW"; rc3=$?
echo "    (e) approve=$rc deny=$rc2 password=$rc3: $(counts)"
check "(e) approve, deny and the password as before; the tailnet address never dialled" \
  test "$rc$rc2$rc3:$(counts)" = "000:LAN 6 checked/3 asked, tailnet 0/0"
pkill -f -- "--port 7831 " 2>/dev/null; pkill -f -- "--port 7832 " 2>/dev/null

step "12l. setup --tailnet"
# pair.py's side of it (pairing v4) is not in this test: a wrapper notes the two options, answers
# --tailnet-out with what /tmp/fake-tailnet holds, and leaves the pairing to the real pair.py.
cp -a "$W/tools/." /w4/tools/
mv /w4/tools/pair.py /w4/tools/pair_real.py
cat > /w4/tools/pair.py <<'PY'
import os, shutil, subprocess, sys
args, opts = sys.argv[1:], {}
for o in ("--tailnet-self", "--tailnet-out"):
    if o in args:
        i = args.index(o)
        opts[o] = args[i + 1]
        del args[i:i + 2]
real = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pair_real.py")
rc = subprocess.call([sys.executable, "-I", real] + args, close_fds=False)
if args[0] == "pair":
    with open("/tmp/fake-pair.args", "w") as f:
        f.write("self=%s\n" % opts.get("--tailnet-self"))
    if rc == 0 and "--tailnet-out" in opts:
        shutil.copyfile("/tmp/fake-tailnet", opts["--tailnet-out"])
sys.exit(rc)
PY
TI=/w4/tools/install.sh
# The probe is the real one, except that this container has no 100.64.0.10: while /tmp/fake-ts-at exists,
# its check of that address goes to the address in the file.
sed -i 's|^MODE=before$|[ "$1 $2" = "check phone=100.64.0.10:7777" ] \&\& [ -s /tmp/fake-ts-at ] \&\& set -- check "phone=$(cat /tmp/fake-ts-at)" "$3"\n&|' /w4/tools/sudostamp-probe.sh
check "(the stand-in is in the probe)" grep -q fake-ts-at /w4/tools/sudostamp-probe.sh
fake_tailscale() {   # $1 = IPv4, $2 = IPv6; empty = none
  printf '#!/bin/sh\ncase "$1 $2" in "ip -4") a="%s" ;; "ip -6") a="%s" ;; *) exit 1 ;; esac\n[ -n "$a" ] && echo "$a"\n' "$1" "$2" > /usr/local/bin/tailscale
  chmod 0755 /usr/local/bin/tailscale
}
echo approve > /tmp/mode
state0="$(stack_state)"
bash "$TI" setup --phone 127.0.0.1:7841 --tailnet </dev/null > /tmp/setup-ts0.log 2>&1; rc=$?
check "no tailscale here: exit 2, says so" bash -c "[ $rc = 2 ] && grep -q 'tailscale is not installed' /tmp/setup-ts0.log"
fake_tailscale "" ""
bash "$TI" setup --phone 127.0.0.1:7841 --tailnet </dev/null > /tmp/setup-ts1.log 2>&1; rc=$?
check "no Tailscale address: exit 2, says so" bash -c "[ $rc = 2 ] && grep -q 'no Tailscale address' /tmp/setup-ts1.log"
fake_tailscale 192.0.2.7 ""
bash "$TI" setup --phone 127.0.0.1:7841 --tailnet </dev/null > /tmp/setup-ts2.log 2>&1; rc=$?
check "an address outside the ranges: exit 2" bash -c "[ $rc = 2 ] && grep -q 'did not print one address' /tmp/setup-ts2.log"
fake_tailscale 100.64.0.7 fd7a:115c:a1e0::7%eth0
bash "$TI" setup --phone 127.0.0.1:7841 --tailnet </dev/null > /tmp/setup-ts2b.log 2>&1; rc=$?
check "an address with a zone id: exit 2" bash -c "[ $rc = 2 ] && grep -q 'not one bare address' /tmp/setup-ts2b.log"
fake_tailscale 100.64.0.7 fd7a:115c:a1e0::7
bash "$TI" setup --phone 127.0.0.1:7841 --tailnet --key "$KEYLINE" </dev/null > /tmp/setup-ts3.log 2>&1; rc=$?
check "with --key there is no pairing to carry the addresses: exit 2" bash -c "[ $rc = 2 ] && grep -q 'needs pairing' /tmp/setup-ts3.log"
bash "$I" apply --tailnet > /dev/null 2>&1; rc=$?; bash "$I" setup --tailnet-phone "$TSA" </dev/null > /dev/null 2>&1; rc2=$?
check "--tailnet is setup's, --tailnet-phone is not: exit 2" test "$rc$rc2" = 22
echo 203.0.113.5:7777 > /tmp/fake-tailnet
cp "/etc/authorized_keys/$U.keys" /tmp/keys.before
pairing_phone 7841
type_code_from /tmp/p7841.code | bash "$TI" setup --phone 127.0.0.1:7841 --tailnet > /tmp/setup-ts4.log 2>&1; rc=$?
check "a phone address that is not a tailnet one is refused after pairing, before anything is pinned" \
  bash -c "[ $rc != 0 ] && grep -q 'tailnet address that is not one' /tmp/setup-ts4.log && [ \"\$(cksum < /tmp/keys.before)\" = \"\$(cksum < /etc/authorized_keys/$U.keys)\" ]"
check "through all of that the stack is unchanged" test "$state0" = "$(stack_state)"

printf '100.64.0.10:7777\n[fd7a:115c:a1e0::10]:7777\n' > /tmp/fake-tailnet
echo 127.0.0.1:7842 > /tmp/fake-ts-at        # the switch on the phone is on: it answers there, with the new key
pairing_phone 7842
type_code_from /tmp/p7842.code | bash "$TI" setup --phone 127.0.0.1:7842 --tailnet > /tmp/setup-ts5.log 2>&1
check "setup --tailnet succeeds" grep -q "Done. Every sudo now asks your phone first" /tmp/setup-ts5.log
check "pair.py was given both of this computer's addresses, IPv4 first" grep -qxF "self=100.64.0.7,fd7a:115c:a1e0::7" /tmp/fake-pair.args
check "the block has the LAN address, then the first of the phone's tailnet addresses" \
  bash -c "[ \"\$(grep -o 'ssh_agent_addr=[^ ]*' '$TARGET' | tr '\n' ' ')\" = 'ssh_agent_addr=127.0.0.1:7842 ssh_agent_addr=100.64.0.10:7777 ' ]"
check "sudo works via the phone with NO password" as_user_sudo ""

# The phone reports its address whatever the person chose. With the switch off it does not answer there.
rm -f /tmp/fake-ts-at
pairing_phone 7844
python3 "$W/tools/test/drive_setup.py" "$TI" 127.0.0.1:7844 /tmp/p7844.code /tmp/setup-ts7.out --tailnet > /tmp/setup-ts7.res 2>&1
check "reported, but no answer over Tailscale: setup succeeds, and the tailnet event says it was not set up" \
  bash -c "grep -q '^RESULT done=true .*steps=pairing:start,pairing:ok,tailnet:ok,install:start' /tmp/setup-ts7.res && grep -q '\"step\":\"tailnet\".*did not answer over Tailscale' /tmp/setup-ts7.out && grep -q 'WARN.*did not answer over Tailscale' /tmp/setup-ts7.out.stderr"
check "and the block is LAN-only" bash -c "[ \"\$(grep -c pam_rssh '$TARGET')\" = 1 ] && grep -q 'ssh_agent_addr=127.0.0.1:7844' '$TARGET' && ! grep -q 100.64 '$TARGET'"

: > /tmp/fake-tailnet
pairing_phone 7843
python3 "$W/tools/test/drive_setup.py" "$TI" 127.0.0.1:7843 /tmp/p7843.code /tmp/setup-ts6.out --tailnet > /tmp/setup-ts6.res 2>&1
sed 's/^/    | /' /tmp/setup-ts6.res
check "the phone's Tailscale was off (--json): setup still succeeds, with a tailnet event saying so" \
  bash -c "grep -q '^RESULT done=true .*steps=pairing:start,pairing:ok,tailnet:ok,install:start' /tmp/setup-ts6.res && grep -q '\"step\":\"tailnet\",\"status\":\"ok\",\"text\":\"LAN only: the phone.s Tailscale was off while pairing' /tmp/setup-ts6.out"
check "and the human text warns" grep -q "WARN.*LAN only: the phone's Tailscale was off while pairing" /tmp/setup-ts6.out.stderr
check "and the block is LAN-only" bash -c "[ \"\$(grep -c pam_rssh '$TARGET')\" = 1 ] && grep -q 'ssh_agent_addr=127.0.0.1:7843' '$TARGET'"
pkill -f -- "--port 784[1234] " 2>/dev/null
rm -rf /w4 /usr/local/bin/tailscale /tmp/fake-tailnet /tmp/fake-pair.args /tmp/fake-ts-at
cat /tmp/pam.one > "$TARGET"; cat /tmp/keys.one > "/etc/authorized_keys/$U.keys"

step "12i. with the phone gone the desktop hears skipped (away)"
stop_listener; start_listener
pkill -f -- "--port 7811 " 2>/dev/null; sleep 0.5
ev_reset
sudo_marker /tmp/e2e.pw m-away; rc=$?
ev_wait 2
check "no phone: the password works" test "$rc" = 0
check "and the desktop hears skipped (away), then not-approved" ev_is --events skipped,not-approved --reason away --pid "$(cat /tmp/ev.pid)" --command "echo m-away"
stop_listener
rm -rf "/run/user/$UID_T" /tmp/ev.* /tmp/e2e.pw /tmp/e2e.empty /tmp/rootflag

step "13. doctor"
pairing_phone 7801
type_code_from /tmp/p7801.code | bash "$I" setup --phone 127.0.0.1:7801 > /tmp/setup-doc.log 2>&1
check "setup for doctor" grep -q "Done. Every sudo now asks your phone first" /tmp/setup-doc.log
# Everything doctor must leave alone: contents and metadata.
snap() {
  cksum "$TARGET" "/etc/authorized_keys/$U.keys" /usr/local/sbin/sudostamp-probe "$MARK" "$MOD" 2>&1
  # Not the "total" lines: they count allocated blocks, which a filesystem may still change for a
  # file written before doctor ran (CI's ZFS commits every ~5 s; doctor's no-phone path takes ~10 s).
  # Every entry's name, owner, mode, size and timestamp still must not move, and a file created and
  # deleted would show in its directory's timestamp.
  ls -la --time-style=full-iso /etc/pam.d /etc/authorized_keys /usr/local/sbin /var/lib/sudostamp "$(dirname "$MOD")" 2>&1 | sed '/^total /d'
}
doc() {   # $1 = log name; sets rc, and fails the run if doctor changed anything
  snap > "/tmp/doctor-$1.before"
  bash "$I" doctor > "/tmp/doctor-$1.log" 2>&1; rc=$?
  sed 's/^/    | /' "/tmp/doctor-$1.log"     # what a person would see
  snap > "/tmp/doctor-$1.after"
  # cksum, not cmp: minimal images have no diffutils (pitfall 15).
  if [ "$(cksum < "/tmp/doctor-$1.before")" = "$(cksum < "/tmp/doctor-$1.after")" ]; then pass "doctor ($1) changed nothing"
  else
    fail "doctor ($1) changed something"
    # Say WHAT, or the next person reruns blind: lines only in before (-) or only in after (+).
    grep -vxFf "/tmp/doctor-$1.after" "/tmp/doctor-$1.before" | sed 's/^/    - /'
    grep -vxFf "/tmp/doctor-$1.before" "/tmp/doctor-$1.after" | sed 's/^/    + /'
  fi
  # The same run as JSON (docs/DESKTOP.md): same exit code, the same checks, valid, read-only too.
  bash "$I" doctor --json > "/tmp/doctor-$1.json" 2>/dev/null; jrc=$?
  snap > "/tmp/doctor-$1.after-json"
  if [ "$jrc" = "$rc" ] && python3 "$W/tools/test/check_doctor_json.py" "/tmp/doctor-$1.json" --exit "$rc" --plain "/tmp/doctor-$1.log"; then
    pass "doctor --json ($1): valid, exit $rc, the same checks as plain"
  else
    fail "doctor --json ($1): exit $jrc (plain $rc), or invalid"
  fi
  if [ "$(cksum < "/tmp/doctor-$1.before")" = "$(cksum < "/tmp/doctor-$1.after-json")" ]; then pass "doctor --json ($1) changed nothing"
  else fail "doctor --json ($1) changed something"; fi
}
doc healthy
check "doctor on a healthy install exits 0" test "$rc" = 0
check "and prints no FAIL or WARN" bash -c "! grep -qE 'FAIL|WARN' /tmp/doctor-healthy.log"
check "and says pam_rssh is patched" grep -q "pam_rssh: patched (timeouts)" /tmp/doctor-healthy.log
check "and that the phone offers the pinned key" grep -q "offers $U's pinned key" /tmp/doctor-healthy.log
check "the JSON of a healthy install: no warn, no fail, the stable ids" \
  bash -c "! grep -qE '\"status\":\"(warn|fail)\"' /tmp/doctor-healthy.json && grep -q '\"id\":\"helper-probe\"' /tmp/doctor-healthy.json && grep -q '\"id\":\"local-reader\"' /tmp/doctor-healthy.json"
# Without root: everything a user can read is checked; what needs root says so (a WARN), not FAIL.
snap > /tmp/doctor-user.before
su "$U" -c "env SUDOSTAMP_USER=$U bash '$I' doctor --json" > /tmp/doctor-user.json 2>/dev/null; urc=$?
su "$U" -c "env SUDOSTAMP_USER=$U bash '$I' doctor" > /tmp/doctor-user.log 2>&1; uprc=$?
snap > /tmp/doctor-user.after
check "doctor --json as the test user: valid, a 'needs root' WARN, no FAIL, exit 2" \
  bash -c "[ $urc = 2 ] && python3 '$W/tools/test/check_doctor_json.py' /tmp/doctor-user.json --exit $urc --needs-root --plain /tmp/doctor-user.log"
check "and plain doctor as the user exits the same way" test "$uprc" = "$urc"
check "and the user's run changed nothing" bash -c "[ \"\$(cksum < /tmp/doctor-user.before)\" = \"\$(cksum < /tmp/doctor-user.after)\" ]"

# Something answers at the phone's address, but it is not the paired phone.
pkill -f -- "--port 7801 " 2>/dev/null; sleep 0.5
python3 "$W/tools/test/mock_agent.py" --port 7801 --pubkey-out /tmp/doc2.pub --mode-file /tmp/mode > /tmp/doc2.log 2>&1 &
for _ in $(seq 1 50); do [ -s /tmp/doc2.pub ] && break; sleep 0.1; done
doc wrongkey
check "a phone that does not offer the pinned key: exit 1, FAIL, a fix command" \
  bash -c "[ $rc = 1 ] && grep -q 'FAIL.*does not offer the key pinned' /tmp/doctor-wrongkey.log && grep -q 'fix: sudo .* setup' /tmp/doctor-wrongkey.log"

pkill -f -- "--port 7801 " 2>/dev/null; sleep 0.5
doc nophone
check "with the phone stopped: exit 1, FAIL on the phone, a fix command" \
  bash -c "[ $rc = 1 ] && grep -q 'FAIL.*phone: nothing answers at 127.0.0.1:7801' /tmp/doctor-nophone.log && grep -q 'fix: ' /tmp/doctor-nophone.log"

chmod 0666 "/etc/authorized_keys/$U.keys"
doc keyperms
check "a key file anyone can write: exit 1 and FAIL on the pinned key" \
  bash -c "[ $rc = 1 ] && grep -q 'FAIL.*pinned key' /tmp/doctor-keyperms.log && grep -q 'fix: sudo chown' /tmp/doctor-keyperms.log"
chmod 0644 "/etc/authorized_keys/$U.keys"

cp "$TARGET" /tmp/pam.doc
{ head -1 /tmp/pam.doc; echo "$BEGIN_LINE"; tail -n +2 /tmp/pam.doc | grep -vF '# >>> SudoStamp >>>' | grep -vF '# <<< SudoStamp <<<'; } > "$TARGET"
doc damaged
check "a damaged block: exit 1 and FAIL on the PAM block" \
  bash -c "[ $rc = 1 ] && grep -q 'FAIL.*PAM block: damaged markers' /tmp/doctor-damaged.log"
cp /tmp/pam.doc "$TARGET"

# No record of a timeouts build: a WARN (only), with the command that builds it.
mv "$MARK" /tmp/marker.hold
doc unpatched
mv /tmp/marker.hold "$MARK"
check "an unpatched module: WARN with a fix" \
  bash -c "grep -q 'WARN.*NOT patched' /tmp/doctor-unpatched.log && grep -q 'fix: sudo .* apply' /tmp/doctor-unpatched.log"
check "the single-file installer has doctor too" bash -c "bash '$W/dist/sudostamp-setup.sh' doctor 2>&1 | grep -q '=== doctor'"

step "15. setup --json: the same setup, driven the way the desktop app does it"
# stdout is JSON lines (the driver parses every one and checks the protocol), human text goes to
# stderr, the answers come on stdin. First a WRONG code: done:false, and nothing may change.
pairing_phone 7822
cp "/etc/authorized_keys/$U.keys" /tmp/keys.before
cp "/etc/authorized_keys/$U.attestation" /tmp/attest.before
state0="$(stack_state)"
python3 "$W/tools/test/drive_setup.py" "$I" 127.0.0.1:7822 /tmp/p7822.code /tmp/setupj-wrong.out --wrong-code > /tmp/setupj-wrong.res 2>&1
sed 's/^/    | /' /tmp/setupj-wrong.res /tmp/setupj-wrong.out
check "a wrong code: the protocol held and the last word is done:false" grep -q '^RESULT done=false' /tmp/setupj-wrong.res
check "it asked for the code, and the pairing step failed" \
  bash -c "grep -q 'asked=code ' /tmp/setupj-wrong.res && grep -q '\"step\":\"pairing\",\"status\":\"fail\"' /tmp/setupj-wrong.out && grep -q 'NOTHING was pinned' /tmp/setupj-wrong.out"
check "no later step ran" bash -c "! grep -q '\"step\":\"install\"' /tmp/setupj-wrong.out"
check "nothing pinned: the key file, its attestation record and the PAM stack are unchanged" \
  bash -c "[ \"\$(cksum < /tmp/keys.before)\" = \"\$(cksum < /etc/authorized_keys/$U.keys)\" ] && [ \"\$(cksum < /tmp/attest.before)\" = \"\$(cksum < /etc/authorized_keys/$U.attestation)\" ] && [ '$state0' = \"\$($(declare -f stack_state); TARGET='$TARGET'; stack_state)\" ]"
check "the refused phone's key is nowhere" bash -c "! grep -qF \"\$(awk '{print \$2}' /tmp/p7822.pub)\" /etc/authorized_keys/$U.keys"

pairing_phone 7821
python3 "$W/tools/test/drive_setup.py" "$I" 127.0.0.1:7821 /tmp/p7821.code /tmp/setupj-ok.out > /tmp/setupj-ok.res 2>&1
sed 's/^/    | /' /tmp/setupj-ok.res /tmp/setupj-ok.out
check "setup --json: the protocol held and it ended with done:true and the key's attestation line" \
  grep -q '^RESULT done=true attestation=Key NOT hardware-attested' /tmp/setupj-ok.res
check "it asked for the code once, and every step started and finished in order" \
  grep -q 'asked=code steps=pairing:start,pairing:ok,install:start,install:ok,test:start,test:ok,apply:start,apply:ok$' /tmp/setupj-ok.res
check "the final event names the phone" grep -q "\"done\":true.*\"phone\":\"127.0.0.1:7821\"" /tmp/setupj-ok.out
check "the human text went to stderr, as the interactive run prints it" grep -q "Done. Every sudo now asks your phone first" /tmp/setupj-ok.out.stderr
check "and none of it is on stdout" bash -c "! grep -q 'Done. Every sudo' /tmp/setupj-ok.out"
check "the paired phone's key is the one pinned" \
  bash -c "[ \"\$(awk '{print \$2}' /etc/authorized_keys/$U.keys)\" = \"\$(awk '{print \$2}' /tmp/p7821.pub)\" ]"
check "exactly one block, pointing at that phone, with the hook" \
  bash -c "[ \"\$(grep -c '^# >>> SudoStamp >>>' '$TARGET')\" = 1 ] && grep -q 'ssh_agent_addr=127.0.0.1:7821' '$TARGET' && grep -q ' after phone=127.0.0.1:7821' '$TARGET'"
check "sudo works via the phone with NO password" as_user_sudo ""
check "--json is refused on the commands that have no JSON form" bash -c "bash '$I' status --json >/dev/null 2>&1; [ \$? = 2 ]"
pkill -f -- "--port 7821 " 2>/dev/null; pkill -f -- "--port 7822 " 2>/dev/null; sleep 0.5

step "15b. setup --json --qr: pairing by the desktop's QR code, no code typed"
# The phone "scanned" the secret in /tmp/qr7823.secret. The installer gets it as the first line
# of stdin; it must never appear in a command line.
QRS="ZGVmZ2hpamtsbW5vcHFycw"; WRONG_QRS="AAECAwQFBgcICQoLDA0ODw"
echo "$QRS" > /tmp/qr7823.secret
pairing_phone 7823 --qr-secret-file /tmp/qr7823.secret
check "the phone that scanned proves it to the hello, and only for its own secret" \
  python3 -I -c "
import importlib.util; s = importlib.util.spec_from_file_location('p', '$W/tools/pair.py'); P = importlib.util.module_from_spec(s); s.loader.exec_module(P)
assert P.scanned('127.0.0.1:7823', P.qr_secret('$QRS'))
assert not P.scanned('127.0.0.1:7823', P.qr_secret('$WRONG_QRS'))"
check "--qr is only for setup --json" bash -c "echo $QRS | bash '$I' setup --phone 127.0.0.1:7823 --qr >/dev/null 2>&1; [ \$? = 2 ]"
cp "/etc/authorized_keys/$U.keys" /tmp/keys.before
state0="$(stack_state)"
python3 "$W/tools/test/drive_setup.py" "$I" 127.0.0.1:7823 /dev/null /tmp/setupq-wrong.out --qr "$WRONG_QRS" > /tmp/setupq-wrong.res 2>&1
sed 's/^/    | /' /tmp/setupq-wrong.res
check "a computer without the phone's secret: done:false, stopped at the hello, the phone made no key" \
  bash -c "grep -q '^RESULT done=false' /tmp/setupq-wrong.res && grep -q 'did not prove it scanned' /tmp/setupq-wrong.out && ! grep -q '^qr: commit$' /tmp/p7823.log"
check "a forged commit (no hello, or a wrong secret) is refused without effect" \
  python3 -I -c "
import importlib.util; s = importlib.util.spec_from_file_location('p', '$W/tools/pair.py'); P = importlib.util.module_from_spec(s); s.loader.exec_module(P)
ag = P.Agent('127.0.0.1:7823'); nh = bytes(32); R = P.endpoint(ag.sock.getpeername())
assert ag.ext(P.EXT_QR_COMMIT, P.s(nh) + P.s(P.qr_commit_mac(P.qr_secret('$QRS'), nh, bytes(32), R))) is None
ag.close()"
check "nothing pinned, the stack unchanged" \
  bash -c "[ \"\$(cksum < /tmp/keys.before)\" = \"\$(cksum < /etc/authorized_keys/$U.keys)\" ] && [ '$state0' = \"\$($(declare -f stack_state); TARGET='$TARGET'; stack_state)\" ]"
# A relay in front of the phone, passing every byte: the proof covers where the computer dialled.
python3 "$W/tools/test/mock_agent.py" --port 7824 --relay-to 127.0.0.1:7823 > /tmp/relay7824.log 2>&1 &
sleep 1
python3 "$W/tools/test/drive_setup.py" "$I" 127.0.0.1:7824 /dev/null /tmp/setupq-relay.out --qr "$QRS" > /tmp/setupq-relay.res 2>&1
check "through a relay: refused by the phone, nothing pinned" \
  bash -c "grep -q '^RESULT done=false' /tmp/setupq-relay.res && [ \"\$(cksum < /tmp/keys.before)\" = \"\$(cksum < /etc/authorized_keys/$U.keys)\" ]"
pkill -f -- "--port 7824 " 2>/dev/null
( python3 "$W/tools/test/drive_setup.py" "$I" 127.0.0.1:7823 /dev/null /tmp/setupq-ok.out --qr "$QRS" > /tmp/setupq-ok.res 2>&1 ) &
qpid=$!
# The installer and pair.py, not this test's own driver (which is handed the secret to play the
# desktop app) or the awk doing the looking.
seen=0
for _ in $(seq 1 400); do
  ps -eo args | awk -v s="$QRS" 'index($0, s) && !/drive_setup|awk/ {f=1} END {exit !f}' && seen=1
  kill -0 $qpid 2>/dev/null || break; sleep 0.05
done
wait $qpid
sed 's/^/    | /' /tmp/setupq-ok.res
check "by QR: done:true, nothing asked, every step in order" \
  grep -q '^RESULT done=true attestation=Key NOT hardware-attested.*asked= steps=pairing:start,pairing:ok,install:start,install:ok,test:start,test:ok,apply:start,apply:ok$' /tmp/setupq-ok.res
check "the secret was on no command line while it ran" [ "$seen" = 0 ]
check "the phone that scanned is the one pinned" \
  bash -c "[ \"\$(awk '{print \$2}' /etc/authorized_keys/$U.keys)\" = \"\$(awk '{print \$2}' /tmp/p7823.pub)\" ] && grep -q 'pairing: done (qr)' /tmp/p7823.log"
check "and the secret is not left on disk" bash -c "! grep -rlsF '$QRS' /tmp/sudostamp.* /var/lib/sudostamp 2>/dev/null | grep -q ."
check "sudo works via that phone with NO password" as_user_sudo ""
pkill -f -- "--port 7823 " 2>/dev/null; sleep 0.5

step "14. uninstall"
# A foreign key in the user's file, and a second user's file that is only SudoStamp's.
echo "$EVIL_PUB" >> "/etc/authorized_keys/$U.keys"
grep -v evil "/etc/authorized_keys/$U.keys" > /etc/authorized_keys/other.keys
# And the attestation records setup leaves beside each (pair.py --attest-out), so removal is tested.
for u in "$U" other; do echo "Key NOT hardware-attested (e2e)" > "/etc/authorized_keys/$u.attestation"; done
python3 "$W/tools/test/mock_agent.py" --port 7801 --mode-file /tmp/mode > /tmp/doc3.log 2>&1 &
sleep 1
inst_state() { cksum "$TARGET" /etc/authorized_keys/* /usr/local/sbin/sudostamp-probe "$MARK" "$MOD" 2>&1; }
i0="$(inst_state | cksum)"
echo no | bash "$I" uninstall > /tmp/uninst-no.log 2>&1; rc=$?
if [ "$rc" != 0 ] && [ "$i0" = "$(inst_state | cksum)" ]; then pass "uninstall asks first, and 'no' changes nothing"; else fail "uninstall asks first, and 'no' changes nothing"; fi
# Damaged markers: it must refuse exactly like rollback, before removing anything else.
cp "$TARGET" /tmp/pam.good
{ head -1 /tmp/pam.good; echo "$BEGIN_LINE"; tail -n +2 /tmp/pam.good | grep -vF '# >>> SudoStamp >>>' | grep -vF '# <<< SudoStamp <<<'; } > "$TARGET"
cp "$TARGET" /tmp/pam.broken
if grep -qF "SudoStamp: copied from the vendor file" /tmp/pam.good; then
  echo "  (openSUSE: our vendor copy is removed whole, whatever its markers: refusal not applicable)"
else
  bash "$I" uninstall --yes > /tmp/uninst-damaged.log 2>&1; rc=$?
  check "damaged markers: uninstall refuses and removes nothing" \
    bash -c "[ $rc != 0 ] && grep -q 'damaged SudoStamp markers' /tmp/uninst-damaged.log && [ \"\$(cksum < /tmp/pam.broken)\" = \"\$(cksum < '$TARGET')\" ] && [ -f '$MOD' ] && [ -f /usr/local/sbin/sudostamp-probe ] && [ -f '$MARK' ]"
fi
cp /tmp/pam.good "$TARGET"
calls_before="$(grep -c '^identities:' /tmp/doc3.log)"

bash "$I" uninstall --yes > /tmp/uninst.log 2>&1; rc=$?
sed 's/^/    | /' /tmp/uninst.log
check "uninstall --yes succeeds" test "$rc" = 0
check "the stack is byte for byte what it was before SudoStamp" \
  bash -c "if [ $had_target = 1 ]; then [ \"\$(cksum < '$before')\" = \"\$(cksum < '$TARGET')\" ]; else [ ! -f '$TARGET' ]; fi"
check "the helper scripts, the build record and the backups are gone" \
  bash -c "[ -z \"\$(ls -d /usr/local/sbin/sudostamp-* /var/lib/sudostamp /etc/pam.d/sudostamp-test 2>/dev/null)\" ]"
check "the module SudoStamp built is gone" bash -c "[ ! -e '$MOD' ]"
check "a user's key file that was only SudoStamp's is gone" bash -c "[ ! -e /etc/authorized_keys/other.keys ]"
check "a key file with someone else's key keeps exactly that key" \
  bash -c "[ \"\$(cat /etc/authorized_keys/$U.keys)\" = '$EVIL_PUB' ]"
check "nothing else under /etc/authorized_keys" bash -c "[ \"\$(ls /etc/authorized_keys)\" = '$U.keys' ]"
check "no attestation record is left behind" bash -c "[ -z \"\$(ls /etc/authorized_keys/*.attestation 2>/dev/null)\" ]"
check "it ended with the PAM sanity check" grep -q "only the password gets in now" /tmp/uninst.log
check "sudo with the password still works" as_user_sudo "$PW"
check "sudo without it fails: the phone is not consulted" \
  bash -c "! su $U -c \"sudo -k; sudo -S -p '' true </dev/null\" >/dev/null 2>&1"
check "and nothing connected to the phone's address" bash -c "[ \"\$(grep -c '^identities:' /tmp/doc3.log)\" = '$calls_before' ]"
pkill -f -- "--port 7801 " 2>/dev/null
rm -f "/etc/authorized_keys/$U.keys"; rmdir /etc/authorized_keys 2>/dev/null

step "14b. uninstall where nothing was installed"
i0="$( { cksum < /etc/passwd; stack_state; } | cksum)"
bash "$I" uninstall > /tmp/uninst-none.log 2>&1; rc=$?
if [ "$rc" = 0 ] && grep -q 'not installed here' /tmp/uninst-none.log && [ "$i0" = "$( { cksum < /etc/passwd; stack_state; } | cksum)" ]; then
  pass "a clean no-op: exit 0, says so, changes nothing"; else fail "a clean no-op: exit 0, says so, changes nothing"; fi
# A pam_rssh this installer did not build (a package's) is never removed.
FAKE="$(dirname "$MOD")/pam_rssh.so"
cp "$(dirname "$MOD")/pam_unix.so" "$FAKE"
bash "$I" uninstall --yes > /tmp/uninst-pkg.log 2>&1; rc=$?
check "a pam_rssh with no SudoStamp build record is left alone" bash -c "[ $rc = 0 ] && [ -f '$FAKE' ]"
rm -f "$FAKE"

# On failure, the installer's own output: a CI log shows only PASS/FAIL otherwise.
if [ "$FAIL" -gt 0 ]; then
  for f in /tmp/*.log; do printf '\n--- %s (last 15 lines)\n' "$f"; tail -15 "$f"; done
fi
printf '\n%s: %d passed, %d failed\n' "$( . /etc/os-release; echo "$ID $VERSION_ID")" "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
