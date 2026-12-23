#!/usr/bin/env bash
# scripts/release-build.sh and release-srcinfo.sh, without an SDK, Arch or the network. They run in a
# throwaway repository with stand-ins for Gradle, makepkg and curl (the real bundle-host.sh and
# packaging/):
#   1. dist-a/ holds exactly the files rr-sign expects, under its names, with the right bytes;
#   2. CI's way (SRCINFO made first, no makepkg for the build job) gives the same bytes;
#   3. it refuses a SRCINFO for another archive, a dirty tree and a HEAD that is not the tag.
# What it cannot show: that the real Gradle, makepkg and GitLab behave like the stand-ins.
#
#   tools/test/test_release_build.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
chmod 755 "$W"   # as root (CI), release-srcinfo runs the makepkg stand-in as nobody
fail() { echo "test_release_build: FAIL: $*" >&2; exit 1; }

R="$W/repo"; BIN="$W/bin"
mkdir -p "$R/scripts" "$R/app" "$BIN" "$W/jdk/bin" "$W/sdk"
cp scripts/release-build.sh scripts/release-srcinfo.sh scripts/release-lib.sh scripts/bundle-host.sh "$R/scripts/"
cp -r tools packaging "$R/"
cp .gitignore "$R/"
printf '#!/bin/sh\nexit 0\n' > "$R/scripts/release-check.sh"
cat > "$R/gradlew" <<'SH'
#!/bin/sh
mkdir -p app/build/outputs/apk/release app/build/outputs/bundle/release
echo unsigned-apk > app/build/outputs/apk/release/app-release-unsigned.apk
echo unsigned-aab > app/build/outputs/bundle/release/app-release.aab
SH
# GitLab's tag archive: the tagged tree under one directory.
cat > "$BIN/curl" <<'SH'
#!/bin/sh
while [ $# -gt 0 ]; do [ "$1" = -o ] && out=$2; shift; done
git -C "$FIXTURE" archive --format=tar.gz --prefix=sudostamp-v9.9.9/ v9.9.9 > "$out"
SH
cat > "$BIN/makepkg" <<'SH'
#!/bin/bash
[ "$*" = --printsrcinfo ] || exit 1
. ./PKGBUILD
printf 'pkgbase = %s\n\tpkgver = %s\n\tsha256sums = %s\n' "$pkgname" "$pkgver" "${sha256sums}"
SH
chmod 755 "$R/scripts/"*.sh "$R/gradlew" "$BIN/"*
export GIT_CONFIG_GLOBAL="$W/gitconfig" GIT_CONFIG_NOSYSTEM=1 FIXTURE="$R"
git config --global user.name test; git config --global user.email test@invalid
git config --global --add safe.directory "$R"
git -C "$R" init -q; git -C "$R" add -A; git -C "$R" commit -qm fixture; git -C "$R" tag v9.9.9

run() { PATH="$BIN:$PATH" JAVA_HOME="$W/jdk" ANDROID_HOME="$W/sdk" "$R/scripts/$1" 9.9.9 > "$W/log" 2>&1; }
O="$R/dist-a"
# The names rr-sign compares (its README, "What build-a must produce").
want='PKGBUILD
PKGBUILD-desktop
SRCINFO
SRCINFO-desktop
sudostamp-setup.sh
sudostamp-v9.9.9-unsigned.aab
sudostamp-v9.9.9-unsigned.apk
sudostamp-v9.9.9.tar.gz'
listing() { (cd "$O" && find . -mindepth 1 -printf '%P\n' | LC_ALL=C sort); }

# 1. names and contents, with makepkg here
run release-build.sh || fail "release-build failed: $(cat "$W/log")"
[ "$(listing)" = "$want" ] || fail "dist-a/ holds:
$(listing)"
cmp -s "$O/sudostamp-v9.9.9-unsigned.apk" "$R/app/build/outputs/apk/release/app-release-unsigned.apk" || fail "wrong APK"
cmp -s "$O/sudostamp-v9.9.9-unsigned.aab" "$R/app/build/outputs/bundle/release/app-release.aab" || fail "wrong bundle"
sum=$(sha256sum < "$O/sudostamp-v9.9.9.tar.gz" | cut -d' ' -f1)
for s in '' -desktop; do
  grep -qx 'pkgver=9.9.9' "$O/PKGBUILD$s" && grep -qx 'pkgrel=1' "$O/PKGBUILD$s" && grep -qxF "sha256sums=('$sum')" "$O/PKGBUILD$s" || fail "PKGBUILD$s is not for this tag and archive"
  grep -qF "pkgbase = sudostamp$s" "$O/SRCINFO$s" || fail "SRCINFO$s is the other package's"
done
cp -r "$O" "$W/first"

# 2. as CI does it: build-a-srcinfo first, then the build job, which has no makepkg
run release-srcinfo.sh || fail "release-srcinfo failed: $(cat "$W/log")"
mv "$BIN/makepkg" "$W/makepkg.off"
if command -v makepkg >/dev/null; then echo "test_release_build: note: this machine has makepkg"; fi
run release-build.sh || fail "release-build with dist-srcinfo/ failed: $(cat "$W/log")"
diff -r "$W/first" "$O" >/dev/null || fail "the two ways do not give the same bytes"

# 3. refusals
sed -i 's/sha256sums = .*/sha256sums = 0000/' "$R/dist-srcinfo/SRCINFO-desktop"
if run release-build.sh; then fail "accepted a SRCINFO for another archive"; fi
grep -q 'SRCINFO-desktop is not for 9.9.9' "$W/log" || fail "wrong refusal for a stale SRCINFO: $(cat "$W/log")"
rm -rf "$R/dist-srcinfo"; mv "$W/makepkg.off" "$BIN/makepkg"
touch "$R/untracked"
if run release-build.sh; then fail "built from a dirty tree"; fi
grep -q 'working tree not clean' "$W/log" || fail "wrong refusal for a dirty tree: $(cat "$W/log")"
git -C "$R" add untracked; git -C "$R" commit -qm after-the-tag
if run release-build.sh; then fail "built a commit that is not the tag"; fi
grep -q 'HEAD is not v9.9.9' "$W/log" || fail "wrong refusal off the tag: $(cat "$W/log")"
echo "test_release_build: ok"
