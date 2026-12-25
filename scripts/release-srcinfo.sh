#!/usr/bin/env bash
# The .SRCINFO of both AUR packages for release X.Y.Z -> dist-srcinfo/{SRCINFO,SRCINFO-desktop}.
#
#   scripts/release-srcinfo.sh X.Y.Z
#
# A script of its own so that CI (job build-a-srcinfo) can run it in the pinned Arch image rr-sign
# uses for the same step: rr-sign compares these bytes, and another distribution's makepkg is free
# to write them differently. Needs only what that image has: curl, coreutils, makepkg.
set -euo pipefail
cd "$(dirname "$0")/.."
die() { echo "release-srcinfo: $*" >&2; exit 1; }
VERSION="${1:-}"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "usage: scripts/release-srcinfo.sh X.Y.Z"
. scripts/release-lib.sh
command -v makepkg >/dev/null || die "makepkg not found: run this on Arch"

OUT=dist-srcinfo
rm -rf "$OUT"
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
curl -fsSL "$(aur_url "$VERSION")" -o "$W/src.tar.gz" || die "cannot download the v$VERSION archive"
sum="$(sha256sum < "$W/src.tar.gz" | cut -d' ' -f1)"
# makepkg refuses to run as root, which a CI container is: run it as nobody, in a directory of its own.
if [ "$(id -u)" = 0 ]; then
  # shellcheck disable=SC2034  # read by aur_srcinfo (release-lib.sh)
  MAKEPKG=(setpriv --reuid=65534 --regid=65534 --clear-groups env HOME="$W" makepkg)
  chmod 755 "$W"
fi
mkdir -p "$OUT"
for d in aur:SRCINFO aur-desktop:SRCINFO-desktop; do
  dir=${d%%:*}
  mkdir "$W/$dir"
  aur_pkgbuild "packaging/$dir" "$W/$dir/PKGBUILD" "$VERSION" "$sum"
  [ "$(id -u)" != 0 ] || chown -R 65534:65534 "$W/$dir"
  (cd "$W/$dir" && aur_srcinfo) || die "makepkg --printsrcinfo failed for packaging/$dir"
  cp "$W/$dir/.SRCINFO" "$OUT/${d#*:}"
done
