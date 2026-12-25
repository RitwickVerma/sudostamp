#!/bin/sh
# SudoStamp: is the phone there, holding this user's key? Run by pam_exec right before
# pam_rssh, as /usr/local/sbin/sudostamp-probe phone=<address> keys=<key-directory>:
#
#   auth  [success=ignore ignore=ignore default=1]  pam_exec.so quiet <this> phone=<addr> keys=<dir>
#   auth  sufficient                                pam_rssh.so ...
#   auth  [success=ignore ignore=ignore default=ignore]  pam_exec.so quiet <this> after phone=<addr> keys=<dir>
#
# With a second, tailnet address (install.sh --tailnet-phone) there are two probe + pam_rssh pairs, LAN
# then tailnet; the LAN one is called as `first ... budget=1.5`, the tailnet one with `budget=2.5`
# (docs/DESIGN.md, "LAN first, then the tailnet").
#
# key=value, not bare values: Linux-PAM reads an argument that STARTS with "[" as bracket-
# quoted, so a bare "[fd00::1]:7777" would arrive mangled (pam_rssh's ssh_agent_addr=[...] is
# safe for the same reason).
#
# Exit 0 only if the agent at <addr> answers REQUEST_IDENTITIES within a few seconds and lists
# a key pinned in <dir>/$PAM_USER.keys. Anything else skips pam_rssh, and sudo goes straight
# to the password.
#
# WHY: pam_rssh sets no timeout on its socket. Whatever holds the pinned address -- another
# device after a DHCP change, or something on the network that accepts the connection and
# never answers -- would hold sudo for as long as it liked, and the password prompt would
# never come. This check bounds that at a few seconds. (It is not a defence against something
# that answers here and then stalls pam_rssh; that needs a timeout in pam_rssh itself.)
#
# FOUR MODES, one file (so the bundle and the packages carry one helper, not two):
#   (none)  before pam_rssh: the pause flag, the phone check, then a notification
#   first   the same, when another address is tried after this one: a skip here is not the end of
#           the story, so it is not reported (the probe of the last address reports it)
#   after   the line after pam_rssh: runs only when the phone did not authenticate (denied,
#           timed out, gone, or skipped above). Sends `not-approved` and ALWAYS exits 0
#   check   the phone check alone, for `install.sh doctor` (no flag, no notification)
#
# budget=<seconds>, optional and last: the phone check's whole time, above 0 and at most 4 (the
# default). It exists so that two addresses can share the 4 s one dead phone may cost.
#
# DESKTOP NOTIFICATIONS (docs/DESKTOP.md). Everything beyond the phone check is a courtesy to
# the person at the desk and can only ever make this probe SKIP the phone (the pause flag):
# nothing here makes anything authenticate, and nothing here changes the exit code or the 4 s
# budget of the phone check. The one place root could be tricked is /run/user/<uid>/sudostamp/,
# which belongs to the user, who can put a symlink there. So every access to it (the flag, the
# socket, /proc/<sudo>/cmdline) is made as the user: under sudo we already are the user (pam_exec
# runs us with the caller's real uid), and from a root caller the access is made after dropping
# to the user with setpriv (real, effective and saved ids, and the groups), so a symlink reaches
# only what the user could reach anyway. No way to be the user: no events and no pause, never "do
# it as root instead". Each helper is killed at 250 ms (about 20 ms on a desktop), every failure
# ignored.
#
# Read-only, no state. PATH is set here because pam_exec passes the caller's.
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
MODE=before
case "${1:-}" in after|check|first) MODE="$1"; shift ;; esac
# A user name becomes a file name: nothing that could leave the key directory.
case "${PAM_USER:-}" in ''|.*|*/*) exit 1 ;; esac
BUDGET=4.0
if [ $# -eq 3 ]; then
  case "$3" in budget=*) BUDGET="${3#budget=}" ;; *) exit 1 ;; esac
  # Digits with at most one dot; python checks the range.
  case "$BUDGET" in ''|.*|*[!0-9.]*|*.*.*) exit 1 ;; esac
  set -- "$1" "$2"
fi
[ $# -eq 2 ] || exit 1
case "$1" in phone=*) ;; *) exit 1 ;; esac
case "$2" in keys=/*) ;; *) exit 1 ;; esac
PHONE="${1#phone=}"
KEYFILE="${2#keys=}/$PAM_USER.keys"

# ----------------------------------------------------------- who runs the helpers, as whom
# pam_exec runs us with the caller's REAL uid unless told `seteuid`, and sudo's real uid is the
# user's: under sudo this script is already the person it is about, with no privilege at all
# (found by looking: `id` in a probe under sudo). Then the helpers run as we are. From a root
# caller (pam_check.py, `su`, polkit, pam_exec seteuid) they run after dropping to the user with
# setpriv, so that root never follows anything the user planted. Any other uid, or no setpriv:
# no helpers at all (skip, never "do it as root instead").
CAN_EMIT=0
DROP=0
EV_UID=""
EV_GID=""
if [ "$MODE" != check ]; then
  EV_UID="$(id -u -- "$PAM_USER" 2>/dev/null)"
  case "$EV_UID" in ''|0|*[!0-9]*) ;; *)
    case "$PPID" in ''|*[!0-9]*) ;; *)
      ME="$(id -u 2>/dev/null)"
      if [ "$ME" = "$EV_UID" ]; then
        CAN_EMIT=1
      elif [ "$ME" = 0 ] && command -v setpriv >/dev/null 2>&1; then
        EV_GID="$(id -g -- "$PAM_USER" 2>/dev/null)"
        case "$EV_GID" in ''|*[!0-9]*) ;; *) CAN_EMIT=1; DROP=1 ;; esac
      fi ;;
    esac ;;
  esac
fi

# as_user CMD...: run CMD as the user, killed at 250 ms: the hard cap, whatever stalls (a loaded
# machine can take 100 ms just to start python; the helpers' own timers start after that). At most
# two run per sudo (the flag, the event), so the desktop costs half a second at the very worst.
# No input, no output.
as_user() {
  if [ "$DROP" = 1 ]; then
    set -- setpriv --reuid="$EV_UID" --regid="$EV_GID" --init-groups -- "$@"
  fi
  if command -v timeout >/dev/null 2>&1; then
    timeout -s KILL 0.25 "$@" </dev/null >/dev/null 2>&1
  else
    "$@" </dev/null >/dev/null 2>&1
  fi
}

# ------------------------------------------------- the pause flag (read AS THE USER)
# Exit 0 = paused: the file is empty (or only white space) = until resumed, or holds a decimal
# unix time in the future = until then. Missing, not a regular file (a FIFO would hold sudo),
# unreadable, too long, malformed or in the past = not paused. A symlink is followed, as the
# user: it reaches what the user can read and nothing more.
PAUSE_SH='f="/run/user/$1/sudostamp/paused"
[ -f "$f" ] && [ -r "$f" ] || exit 1
raw="$(head -c 33 "$f" 2>/dev/null)" || exit 1
[ "${#raw}" -le 32 ] || exit 1
c="$(printf "%s" "$raw" | tr -d " \t\r\n")"
case "$c" in
  "") exit 0 ;;
  *[!0-9]*) exit 1 ;;
esac
[ "${#c}" -le 12 ] && [ "$c" -gt "$(date +%s)" ]'

# ------------------------------------------- the event (sent AS THE USER, killed at 250 ms)
# argv: uid sudo-pid event reason phone tty. Every failure exits 0: no socket, a socket of the
# wrong kind, one nobody reads. The alarm gives up 70 ms after start-up; the send waits 30 ms at most.
EVENT_PY=$(cat <<'PY'
import _socket, os, signal, sys, time

# _socket and a hand-built JSON string, not socket and json: their imports are most of the start-up.
uid, pid, event, reason, phone, tty = sys.argv[1:7]
signal.signal(signal.SIGALRM, lambda *_: os._exit(0))
signal.setitimer(signal.ITIMER_REAL, 0.07)


def clean(text, limit):
    return "".join("?" if ord(c) < 32 or 0x7f <= ord(c) < 0xa0 else c for c in text)[:limit]


def q(text):                                         # control characters are gone already
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def send():
    try:
        with open("/proc/%s/cmdline" % pid, "rb") as f:
            argv = f.read(65536)
    except OSError:
        argv = b""                                   # hidepid: the notification says "sudo"
    command = clean(argv.rstrip(b"\0").replace(b"\0", b" ").decode("utf-8", "replace"), 512)
    head = '{"v":1,"event":%s,"sudo_pid":%d,"tty":%s,"command":' % (q(event), int(pid), q(clean(tty, 64)))
    tail = ',%s"phone":%s,"ts":%d}' % ('"reason":%s,' % q(reason) if event == "skipped" else "",
                                       q(clean(phone, 64)), int(time.time()))
    while True:
        body = (head + q(command) + tail).encode("utf-8", "replace")
        if len(body) <= 2048 or not command:
            break
        command = command[:max(0, len(command) - 64)]  # multi-byte or quoted text
    s = _socket.socket(_socket.AF_UNIX, _socket.SOCK_DGRAM)
    s.settimeout(0.03)                               # a socket whose buffer is full would block
    s.sendto(body, "/run/user/%s/sudostamp/events.sock" % uid)


try:
    send()
except Exception:
    pass
os._exit(0)
PY
)

# emit EVENT [REASON]
emit() {
  [ "$CAN_EMIT" = 1 ] || return 0
  as_user python3 -I -S -c "$EVENT_PY" "$EV_UID" "$PPID" "$1" "${2:-}" "$PHONE" "${PAM_TTY:-}"
}

# ----------------------------------------------------------- the phone check
# Exit 0: the phone offers a pinned key. 2: it answers but offers none (the caller turns that
# into 1; it only picks the notification's reason). Anything else: 1.
#
# $1 = a pid whose command line describes this sudo, or empty. When the phone offers the key and
# that command line is an agent's run (sudostamp ask), it goes to the phone on the same connection
# (extension context-v1@sudostamp) so its approval can say what it is for (docs/AGENTS-SUDO.md).
# Nothing else is sent: an ordinary command line can hold a password. It is a courtesy: whatever the
# phone answers, or fails to, the exit status is the same, and it never adds to the 4 s.
phone_check() {
python3 -I - "$PHONE" "$KEYFILE" "${1:-}" "$BUDGET" <<'PY'
import base64, socket, struct, sys, time

MAX_BUDGET = 4.0                                 # seconds, all of it: connect and answer
BUDGET = float(sys.argv[4]) if len(sys.argv) > 4 else MAX_BUDGET
if not 0 < BUDGET <= MAX_BUDGET:
    sys.exit(1)
end = time.monotonic() + BUDGET


def describe(s, rx, pid):
    # Only an agent's run is described: `sudo [-k] [--] /usr/local/sbin/sudostamp-run <sha256>
    # <agent> -- <why>`, which is made to be shown (a hash, a name, a reason the agent wrote for
    # the person). Any other command line can carry a password (`mysql -p...`, a token) and the
    # LAN connection is plain TCP to whatever holds the phone's address, so it is never sent.
    # The phone cleans the text again (it is input there too).
    if not pid.isdigit():
        return
    with open("/proc/%s/cmdline" % pid, "rb") as f:
        argv = f.read(65536).rstrip(b"\0").split(b"\0")
    i = 1 if argv and argv[0].rsplit(b"/", 1)[-1] == b"sudo" else 0
    if i == 0:
        return
    if argv[i:i + 1] == [b"-k"]:
        i += 1
    if argv[i:i + 1] == [b"--"]:
        i += 1
    run = argv[i:]
    if (len(run) < 5 or run[0] != b"/usr/local/sbin/sudostamp-run" or run[3] != b"--"
            or len(run[1]) != 64 or run[1].strip(b"0123456789abcdef")):
        return
    text = b" ".join(argv).decode("utf-8", "replace")
    text = "".join("?" if ord(c) < 32 or 0x7f <= ord(c) < 0xa0 else c for c in text)[:512]
    name, cmd = b"context-v1@sudostamp", text.encode("utf-8")
    payload = bytes([27]) + struct.pack(">I", len(name)) + name + struct.pack(">I", len(cmd)) + cmd
    global end
    end = min(end, time.monotonic() + 0.5)       # the answer may take half a second, no more
    s.sendall(struct.pack(">I", len(payload)) + payload)
    n = struct.unpack(">I", rx(4))[0]            # SUCCESS or FAILURE: either is fine; read a
    if n <= 16:                                  # sane answer, never a huge one
        rx(n)


try:
    pinned = set()
    with open(sys.argv[2]) as f:
        for line in f:                           # pam_rssh's reading: a comment or a damaged
            parts = line.split()                 # line is skipped, never the end of the check
            if len(parts) >= 2 and not parts[0].startswith("#"):
                try:
                    pinned.add(base64.b64decode(parts[1], validate=True))
                except ValueError:
                    pass
    host, port = sys.argv[1].rsplit(":", 1)
    s = socket.create_connection((host.strip("[]"), int(port)), timeout=BUDGET)
    s.sendall(struct.pack(">IB", 1, 11))         # REQUEST_IDENTITIES

    def rx(n):
        b = b""
        while len(b) < n:
            left = end - time.monotonic()
            if left <= 0:
                raise TimeoutError
            s.settimeout(left)
            c = s.recv(n - len(b))
            if not c:
                raise EOFError
            b += c
        return b

    n = struct.unpack(">I", rx(4))[0]
    if not 5 <= n <= 65536:
        sys.exit(1)
    body = rx(n)
    if body[0] != 12:
        sys.exit(1)
    count, o = struct.unpack(">I", body[1:5])[0], 5
    for _ in range(min(count, 64)):
        for field in (0, 1):                     # key blob, then comment
            l = struct.unpack(">I", body[o:o + 4])[0]
            if field == 0 and body[o + 4:o + 4 + l] in pinned:
                try:
                    describe(s, rx, sys.argv[3])
                except Exception:
                    pass                         # old phone, slow phone, no /proc: no matter
                sys.exit(0)
            o += 4 + l
    sys.exit(2)
except Exception:
    pass
sys.exit(1)
PY
}

case "$MODE" in
  after)
    # Reached only when the phone path did not authenticate. Says so; never matters.
    emit not-approved
    exit 0 ;;
  check)
    phone_check; rc=$?
    [ "$rc" = 2 ] && rc=1
    exit "$rc" ;;
esac

# The pause flag first: paused means the phone is not even dialled, so it sees nothing.
if [ "$CAN_EMIT" = 1 ] && as_user sh -c "$PAUSE_SH" sh "$EV_UID"; then
  [ "$MODE" = first ] || emit skipped paused
  exit 1
fi

phone_check "$PPID"; rc=$?
case "$MODE:$rc" in
  *:0) emit asking ;;
  first:*) rc=1 ;;                                # the next address's probe says how it ended
  *:2) emit skipped wrong-key; rc=1 ;;
  *) emit skipped away ;;
esac
exit "$rc"
