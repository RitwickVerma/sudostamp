#!/usr/bin/env bash
# Did two independent builders produce the same release? Compares their hashes.txt (written by
# scripts/release-build.sh) byte for byte; on a difference prints the differing lines and fails.
#
#   scripts/release-agree.sh A/hashes.txt B/hashes.txt
set -euo pipefail
die() { echo "release-agree: $*" >&2; exit 1; }
[ $# -eq 2 ] || die "usage: scripts/release-agree.sh A/hashes.txt B/hashes.txt"
# Two missing or two empty lists are equal and prove nothing.
for f in "$1" "$2"; do [ -s "$f" ] || die "$f is missing or empty"; done
if cmp -s "$1" "$2"; then
  echo "release-agree: the two builds are identical:"
  cat "$1"
  exit 0
fi
echo "release-agree: the two builds DIFFER (< $1, > $2):" >&2
diff "$1" "$2" >&2 || true
exit 1
