#!/usr/bin/env bash
# Everything a release X.Y.Z publishes, built but NOT signed, into dist-unsigned/, with hashes.txt
# over it. No key, no credential, nothing published. The tag pipeline runs it on two runners (jobs
# build-a and build-b) and compares the two hashes.txt (job agree, scripts/release-agree.sh).
#
#   scripts/release-build.sh X.Y.Z
#
# Run from a clean tree at tag vX.Y.Z. Writes:
#   app-release-unsigned.apk, app-release.aab   the input of scripts/sign-apk.sh
#   sudostamp-setup.sh                          the host installer (scripts/bundle-host.sh)
#   sudostamp-vX.Y.Z.tar.gz                     GitLab's archive of the tag: what both AUR packages
#                                               build from, the desktop app included
#   aur/{PKGBUILD,.SRCINFO}, aur-desktop/{PKGBUILD,.SRCINFO}   as scripts/publish-aur.sh makes them
#   hashes.txt                                  sha256sum format, sorted by name, relative names
#
# Needs: JDK 17, the Android SDK (as release.sh package), git, curl, makepkg.
set -euo pipefail
cd "$(dirname "$0")/.."
die() { echo "release-build: $*" >&2; exit 1; }
VERSION="${1:-}"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "usage: scripts/release-build.sh X.Y.Z"
. scripts/release-lib.sh

[ -z "$(git status --porcelain)" ] || die "working tree not clean"
[ "$(git rev-parse HEAD)" = "$(git rev-parse -q --verify "refs/tags/v$VERSION^{commit}")" ] || die "HEAD is not v$VERSION"
# Before anything can fail: output of an earlier run must never pass for this run's.
OUT=dist-unsigned
rm -rf "$OUT"
scripts/release-check.sh "$VERSION" || die "this tree is not release $VERSION"
release_toolchain
command -v makepkg >/dev/null || die "makepkg not found (it writes .SRCINFO)"   # before the long build

build_unsigned_release
scripts/bundle-host.sh "$VERSION" >/dev/null
mkdir -p "$OUT"
cp "$UNSIGNED_APK" "$UNSIGNED_AAB" dist/sudostamp-setup.sh "$OUT/"

W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
sum=""   # the archive's SHA-256, set by aur_source
aur_source "$VERSION" "$W"
cp "$W/src.tar.gz" "$OUT/sudostamp-v$VERSION.tar.gz"
# makepkg refuses to run as root, which a CI container is: run it as nobody, in a directory of its own.
if [ "$(id -u)" = 0 ]; then
  # shellcheck disable=SC2034  # read by aur_srcinfo (release-lib.sh)
  MAKEPKG=(setpriv --reuid=65534 --regid=65534 --clear-groups env HOME="$W" makepkg)
  chmod 755 "$W"
fi
for d in aur aur-desktop; do
  mkdir "$W/$d" "$OUT/$d"
  aur_pkgbuild "packaging/$d" "$W/$d/PKGBUILD" "$VERSION" "$sum"
  [ "$(id -u)" != 0 ] || chown -R 65534:65534 "$W/$d"
  (cd "$W/$d" && aur_srcinfo) || die "makepkg --printsrcinfo failed for packaging/$d"
  cp "$W/$d/PKGBUILD" "$W/$d/.SRCINFO" "$OUT/$d/"
done

(cd "$OUT" && find . -type f ! -name hashes.txt -printf '%P\n' | LC_ALL=C sort | xargs -d '\n' sha256sum > hashes.txt)
cat "$OUT/hashes.txt"
echo "release-build: $OUT/ for $VERSION (unsigned, nothing published)"
