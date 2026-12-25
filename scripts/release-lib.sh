# shellcheck shell=bash
# Steps shared by release.sh, publish-aur.sh, release-build.sh and release-srcinfo.sh, so that what
# the tag pipeline builds is made by the same commands as what release.sh signs and publishes.
# Sourced, never run. The caller has `set -euo pipefail`, its own die(), and is at the top of the
# tree. No step here signs, publishes or reads a secret.
# shellcheck disable=SC2034  # the variables set here are read by the scripts that source this file

# JAVA_HOME and ANDROID_HOME for the Gradle build.
release_toolchain() {
  [ -n "${JAVA_HOME:-}" ] || { command -v java >/dev/null && JAVA_HOME=$(dirname "$(dirname "$(readlink -f "$(command -v java)")")"); }
  : "${JAVA_HOME:?set JAVA_HOME to a JDK 17}"
  export JAVA_HOME PATH="$JAVA_HOME/bin:$PATH"
  if [ -z "${ANDROID_HOME:-}" ] && [ -f local.properties ]; then ANDROID_HOME=$(sed -n 's/^sdk\.dir=//p' local.properties); fi
  : "${ANDROID_HOME:?set ANDROID_HOME (or sdk.dir in local.properties)}"
}

# The unsigned release APK and bundle: exactly what scripts/sign-apk.sh takes.
UNSIGNED_APK=app/build/outputs/apk/release/app-release-unsigned.apk
UNSIGNED_AAB=app/build/outputs/bundle/release/app-release.aab
build_unsigned_release() {
  env -u SUDOSTAMP_KEYSTORE ./gradlew -q --no-daemon -Dorg.gradle.java.home="$JAVA_HOME" \
    ${SUDOSTAMP_GRADLE_ARGS:-} assembleRelease bundleRelease
  [ -f "$UNSIGNED_APK" ] && [ -f "$UNSIGNED_AAB" ] || die "the release build left no APK or bundle"
}

# GitLab's archive of the tag: what both PKGBUILDs download.
aur_url() { echo "https://gitlab.com/ritwick7/sudostamp/-/archive/v$1/sudostamp-v$1.tar.gz"; }

# aur_source VERSION WORKDIR: GitLab's archive of the tag -> WORKDIR/src.tar.gz, its SHA-256 in $sum.
# The archive the AUR will build is GitLab's, not ours: it must hold exactly the tagged tree
# (same files, same bytes) before its checksum is pinned for every user.
aur_source() {
  local version=$1 w=$2
  local url; url=$(aur_url "$version")
  curl -fsSL "$url" -o "$w/src.tar.gz" || die "cannot download $url (is v$version tagged?)"
  sum="$(sha256sum < "$w/src.tar.gz" | cut -d' ' -f1)"
  git fetch -q origin "refs/tags/v$version:refs/tags/v$version" 2>/dev/null || true
  git rev-parse -q --verify "v$version^{commit}" >/dev/null || die "no tag v$version here"
  mkdir "$w/gitlab" "$w/tag"
  tar -xzf "$w/src.tar.gz" -C "$w/gitlab" && git archive "v$version" | tar -x -C "$w/tag" || die "cannot unpack the sources"
  diff -rq "$w/gitlab"/*/ "$w/tag/" >/dev/null || die "GitLab's archive of v$version differs from the tag: not publishing it"
}

# aur_pkgbuild SRCDIR OUTFILE VERSION SHA256: SRCDIR's PKGBUILD set to this release.
aur_pkgbuild() {
  cp "$1/PKGBUILD" "$2"
  sed -i "s/^pkgver=.*/pkgver=$3/; s/^pkgrel=.*/pkgrel=1/; s/^sha256sums=.*/sha256sums=('$4')/" "$2"
}

# .SRCINFO for the PKGBUILD in the current directory. MAKEPKG is an array so that release-srcinfo.sh
# can drop privileges in a CI container, where makepkg would otherwise be root.
MAKEPKG=(makepkg)
aur_srcinfo() { "${MAKEPKG[@]}" --printsrcinfo > .SRCINFO; }
