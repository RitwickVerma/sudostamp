#!/usr/bin/env bash
# scripts/release-build.sh and scripts/release-agree.sh, without an SDK, Arch or the network:
#   1. release-build runs in a throwaway repository with stand-ins for Gradle, makepkg and curl (the
#      real bundle-host.sh and packaging/), and leaves exactly the expected files, under the names
#      release.sh and sign-apk.sh use, all listed in a correct hashes.txt;
#   2. it refuses a dirty tree and a HEAD that is not the tag;
#   3. agree passes on equal hashes.txt and fails, naming the lines, when one hash differs.
# What it cannot show: that the real Gradle, makepkg and GitLab behave like the stand-ins.
#
#   tools/test/test_release_build.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
SRC=$PWD
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
chmod 755 "$W"   # as root (CI), release-build runs the makepkg stand-in as nobody
fail() { echo "test_release_build: FAIL: $*" >&2; exit 1; }

R="$W/repo"; BIN="$W/bin"
mkdir -p "$R/scripts" "$R/app" "$BIN" "$W/jdk/bin" "$W/sdk"
cp scripts/release-build.sh scripts/release-lib.sh scripts/bundle-host.sh "$R/scripts/"
cp -r tools packaging "$R/"
cp .gitignore "$R/"
printf '#!/bin/sh\nexit 0\n' > "$R/scripts/release-check.sh"
cat > "$R/gradlew" <<'SH'
#!/bin/sh
mkdir -p app/build/outputs/apk/release app/build/outputs/bundle/release
echo unsigned-apk > app/build/outputs/apk/release/app-release-unsigned.apk
echo unsigned-aab > app/build/outputs/bundle/release/app-release.aab
SH
# GitLab's tag archive, as far as release-build looks at it: the tagged tree under one directory.
cat > "$BIN/curl" <<'SH'
#!/bin/sh
while [ $# -gt 0 ]; do [ "$1" = -o ] && out=$2; shift; done
git archive --format=tar.gz --prefix=sudostamp-v9.9.9/ v9.9.9 > "$out"
SH
cat > "$BIN/makepkg" <<'SH'
#!/bin/sh
[ "$*" = --printsrcinfo ] || exit 1
grep -E '^(pkgname|pkgver|pkgrel|sha256sums)=' PKGBUILD
SH
chmod 755 "$R/scripts/"*.sh "$R/gradlew" "$BIN/"*
export GIT_CONFIG_GLOBAL="$W/gitconfig" GIT_CONFIG_NOSYSTEM=1
git config --global user.name test; git config --global user.email test@invalid
git -C "$R" init -q; git -C "$R" add -A; git -C "$R" commit -qm fixture; git -C "$R" tag v9.9.9

build() { PATH="$BIN:$PATH" JAVA_HOME="$W/jdk" ANDROID_HOME="$W/sdk" "$R/scripts/release-build.sh" 9.9.9; }

# 1. names, contents, hashes
build > "$W/log" 2>&1 || fail "release-build failed: $(cat "$W/log")"
O="$R/dist-unsigned"
got=$(cd "$O" && find . -type f -printf '%P\n' | LC_ALL=C sort)
want='app-release-unsigned.apk
app-release.aab
aur-desktop/.SRCINFO
aur-desktop/PKGBUILD
aur/.SRCINFO
aur/PKGBUILD
hashes.txt
sudostamp-setup.sh
sudostamp-v9.9.9.tar.gz'
[ "$got" = "$want" ] || fail "dist-unsigned/ holds:
$got"
[ "$(cut -c67- "$O/hashes.txt")" = "$(printf '%s\n' "$want" | grep -vx hashes.txt)" ] || fail "hashes.txt does not list every file, sorted, by relative name: $(cat "$O/hashes.txt")"
(cd "$O" && sha256sum -c --quiet hashes.txt) || fail "hashes.txt does not match the files"
# The names release.sh hands to sign-apk.sh, and the installer it signs.
# shellcheck disable=SC1091
. "$SRC/scripts/release-lib.sh"
cmp -s "$O/$(basename "$UNSIGNED_APK")" "$R/$UNSIGNED_APK" || fail "the APK is not under the name sign-apk.sh is given"
cmp -s "$O/$(basename "$UNSIGNED_AAB")" "$R/$UNSIGNED_AAB" || fail "the bundle is not under the name sign-apk.sh is given"
grep -qF 'scripts/sign-apk.sh "$UNSIGNED_APK" "$UNSIGNED_AAB"' "$SRC/scripts/release.sh" || fail "release.sh no longer signs \$UNSIGNED_APK and \$UNSIGNED_AAB"
grep -qF 'dist/sudostamp-setup.sh' "$SRC/scripts/release.sh" || fail "release.sh no longer calls the installer sudostamp-setup.sh"
sum=$(sha256sum < "$O/sudostamp-v9.9.9.tar.gz" | cut -d' ' -f1)
for d in aur aur-desktop; do
  for f in PKGBUILD .SRCINFO; do
    grep -qx 'pkgver=9.9.9' "$O/$d/$f" && grep -qxF "sha256sums=('$sum')" "$O/$d/$f" || fail "$d/$f is not for this tag and archive"
  done
done

# 2. refusals
touch "$R/untracked"
if build > "$W/log" 2>&1; then fail "built from a dirty tree"; fi
grep -q 'working tree not clean' "$W/log" || fail "wrong refusal for a dirty tree: $(cat "$W/log")"
git -C "$R" add untracked; git -C "$R" commit -qm after-the-tag
if build > "$W/log" 2>&1; then fail "built a commit that is not the tag"; fi
grep -q 'HEAD is not v9.9.9' "$W/log" || fail "wrong refusal off the tag: $(cat "$W/log")"

# 3. agree
agree() { bash "$SRC/scripts/release-agree.sh" "$@" > "$W/log" 2>&1; }
h() { printf '%064d  %s\n' "$1" "$2"; }
{ h 1 app-release.aab; h 2 sudostamp-setup.sh; } > "$W/a"
cp "$W/a" "$W/b"
agree "$W/a" "$W/b" || fail "agree rejects equal hashes: $(cat "$W/log")"
{ h 1 app-release.aab; h 3 sudostamp-setup.sh; } > "$W/b"
if agree "$W/a" "$W/b"; then fail "agree accepted a differing hash"; fi
grep -qxF "< $(h 2 sudostamp-setup.sh)" "$W/log" && grep -qxF "> $(h 3 sudostamp-setup.sh)" "$W/log" || fail "agree does not show the differing lines: $(cat "$W/log")"
! grep -q '^[<>] .*app-release.aab' "$W/log" || fail "agree lists a line that does not differ"
: > "$W/empty"; cp "$W/empty" "$W/empty2"
if agree "$W/empty" "$W/empty2"; then fail "agree accepted two empty lists"; fi
if agree "$W/a" "$W/missing"; then fail "agree accepted a missing list"; fi
echo "test_release_build: ok"
