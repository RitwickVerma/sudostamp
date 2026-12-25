#!/usr/bin/env bash
# Everything a release X.Y.Z publishes, built but NOT signed, into dist-a/. No key, no credential,
# nothing published. The tag pipeline's job build-a runs it; on the signing host, rr-sign makes the same files
# itself and signs only if the two sets are byte for byte identical, so this is the second opinion.
#
#   scripts/release-build.sh X.Y.Z
#
# Run from a clean tree at tag vX.Y.Z. dist-a/ then holds exactly these, which is what rr-sign
# expects (it refuses a missing or an extra file):
#   sudostamp-vX.Y.Z-unsigned.apk, sudostamp-vX.Y.Z-unsigned.aab
#   sudostamp-setup.sh          the host installer (scripts/bundle-host.sh)
#   sudostamp-vX.Y.Z.tar.gz     GitLab's archive of the tag: what both AUR packages build from
#   PKGBUILD, SRCINFO, PKGBUILD-desktop, SRCINFO-desktop
#
# Needs: JDK 17, the Android SDK (as release.sh package), git, curl, and either makepkg or
# dist-srcinfo/ from scripts/release-srcinfo.sh.
set -euo pipefail
cd "$(dirname "$0")/.."
die() { echo "release-build: $*" >&2; exit 1; }
VERSION="${1:-}"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "usage: scripts/release-build.sh X.Y.Z"
. scripts/release-lib.sh

[ -z "$(git status --porcelain)" ] || die "working tree not clean"
[ "$(git rev-parse HEAD)" = "$(git rev-parse -q --verify "refs/tags/v$VERSION^{commit}")" ] || die "HEAD is not v$VERSION"
# Before anything can fail: output of an earlier run must never pass for this run's.
OUT=dist-a
rm -rf "$OUT"
scripts/release-check.sh "$VERSION" || die "this tree is not release $VERSION"
release_toolchain
[ -d dist-srcinfo ] || command -v makepkg >/dev/null || die "no makepkg and no dist-srcinfo/"   # before the long build

build_unsigned_release
scripts/bundle-host.sh "$VERSION" >/dev/null
mkdir -p "$OUT"
cp "$UNSIGNED_APK" "$OUT/sudostamp-v$VERSION-unsigned.apk"
cp "$UNSIGNED_AAB" "$OUT/sudostamp-v$VERSION-unsigned.aab"
cp dist/sudostamp-setup.sh "$OUT/"

W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
sum=""   # the archive's SHA-256, set by aur_source
aur_source "$VERSION" "$W"
cp "$W/src.tar.gz" "$OUT/sudostamp-v$VERSION.tar.gz"
aur_pkgbuild packaging/aur "$OUT/PKGBUILD" "$VERSION" "$sum"
aur_pkgbuild packaging/aur-desktop "$OUT/PKGBUILD-desktop" "$VERSION" "$sum"

[ -d dist-srcinfo ] || scripts/release-srcinfo.sh "$VERSION"
# Whoever made them, they must describe this version and this archive (a dist-srcinfo/ left by an
# earlier run would not).
for f in SRCINFO SRCINFO-desktop; do
  grep -qE "^[[:space:]]*pkgver = $VERSION\$" "dist-srcinfo/$f" && grep -qE "^[[:space:]]*sha256sums = $sum\$" "dist-srcinfo/$f" || \
    die "dist-srcinfo/$f is not for $VERSION and this archive"
  cp "dist-srcinfo/$f" "$OUT/"
done

(cd "$OUT" && sha256sum -- *)
echo "release-build: $OUT/ for $VERSION (unsigned, nothing published)"
