#!/usr/bin/env bash
# Publish release X.Y.Z to the AUR (sudostamp, the host side, and sudostamp-desktop), and check
# that the AUR now serves both.
#
#   scripts/publish-aur.sh X.Y.Z
#
# For each: builds PKGBUILD + .SRCINFO for the tag (checksum of GitLab's tag archive, as makepkg will
# download it), test-builds the package, commits "sudostamp X.Y.Z" in a fresh clone of the AUR
# repository and pushes it over SSH, then reads the AUR back. Run by `release.sh ship`.
#
# WHY it is part of the release: the phone app and the installer speak one pairing protocol. When
# 1.4.0 changed it, the AUR stayed on 1.3.0 for weeks, and every Arch user with the new app got
# "the phone refused to pair". A release is not done until the AUR has it.
#
# Needs: makepkg (Arch), git, curl, and the AUR key in ssh-agent (ssh-add ~/.ssh/aur): the push
# runs with BatchMode, so it fails at once, with the command to fix it, instead of hanging on a
# passphrase prompt.
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION="${1:-}"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "usage: scripts/publish-aur.sh X.Y.Z" >&2; exit 2; }
die() { echo "publish-aur: $*" >&2; exit 1; }
. scripts/release-lib.sh
command -v makepkg >/dev/null || die "makepkg not found: run this on Arch"
# sudostamp-desktop builds with cargo: rustup's (~/.cargo/bin) is fine, it need not be on PATH.
[ -x "$HOME/.cargo/bin/cargo" ] && PATH="$HOME/.cargo/bin:$PATH"
command -v cargo >/dev/null || die "cargo not found: the desktop package builds with it (pacman -S rust, or rustup)"
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
sum=""   # the archive's SHA-256, set by aur_source
aur_source "$VERSION" "$W"

# served PKG: the version the AUR's own copy of PKG's PKGBUILD names.
# The AUR's RPC, not cgit's PKGBUILD: cgit caches for minutes, and a fresh push read as "not
# served" (1.6.0 died here after pushing sudostamp, before sudostamp-desktop).
served_rpc() {
  curl -fsSL "https://aur.archlinux.org/rpc/v5/info?arg[]=$1" 2>/dev/null |
    python3 -c 'import json,sys
r=json.load(sys.stdin).get("results") or [{}]
print(r[0].get("Version","").rsplit("-",1)[0])' 2>/dev/null || true
}
# A brand-new package is missing from the RPC for a while (sudostamp-desktop's first upload);
# its page knows it at once.
served() {
  local v; v=$(served_rpc "$1")
  [ -n "$v" ] || v=$(curl -fsSL "https://aur.archlinux.org/packages/$1" 2>/dev/null |
    sed -n "s/.*Package Details: $1 \\([^ <]*\\)-[0-9][0-9]*<.*/\\1/p" | sed -n 1p)
  printf '%s\n' "$v"
}

# build PKG DIR CHECK: DIR's PKGBUILD for this tag, test-built (a package that does not build must
# never reach the AUR), CHECK = a file the package must contain. makepkg runs cargo, so the build
# scripts of hundreds of crates: SSH_AUTH_SOCK is removed from their environment, which keeps them
# from finding the agent the ordinary way. It does not keep a hostile one from looking for the
# socket on disk (same user); that would take a separate user or container to rule out.
build() {
  local pkg="$1" dir="$2" check="$3" w="$W/$1"
  if [ "$(served "$pkg")" = "$VERSION" ]; then echo "AUR already serves $pkg $VERSION"; return 0; fi
  mkdir -p "$w/build"
  aur_pkgbuild "$dir" "$w/PKGBUILD" "$VERSION" "$sum"
  cp "$w/PKGBUILD" "$w/build/"
  (cd "$w/build" && env -u SSH_AUTH_SOCK -u SSH_AGENT_PID makepkg -f --nodeps --noconfirm >"$w/makepkg.log" 2>&1) || {
    tail -20 "$w/makepkg.log" >&2; die "makepkg failed for $pkg $VERSION: nothing was pushed"; }
  local p; p=$(ls "$w"/build/"$pkg"-"$VERSION"-1-*.pkg.tar.zst)
  bsdtar -xOf "$p" "$check" >/dev/null || die "$pkg has no $check: nothing was pushed"
  echo "built and checked: $(basename "$p") (source $sum)"
  touch "$w/ready"
}

# push PKG: the built PKGBUILD to the AUR, then read it back.
push() {
  local pkg="$1" w="$W/$1"
  [ -f "$w/ready" ] || return 0
  # A package's first push creates it on the AUR: an empty repository is expected then, and only
  # then. A clone that fails for any other reason must not turn into a fresh history.
  if git ls-remote -q "https://aur.archlinux.org/$pkg.git" >"$w/refs" 2>"$w/ls.err"; then
    if [ -s "$w/refs" ]; then git clone -q "https://aur.archlinux.org/$pkg.git" "$w/aur" || die "cannot clone $pkg"
    else git init -q "$w/aur"; fi
  else
    cat "$w/ls.err" >&2; die "cannot reach the AUR repository of $pkg"
  fi
  cp "$w/PKGBUILD" "$w/aur/PKGBUILD"
  (cd "$w/aur" && aur_srcinfo && git add PKGBUILD .SRCINFO && \
    git -c user.name="$(git -C "$OLDPWD" config user.name)" -c user.email="$(git -C "$OLDPWD" config user.email)" \
      commit -q -m "$pkg $VERSION")
  GIT_SSH_COMMAND="ssh -o BatchMode=yes" git -C "$w/aur" push -q "ssh://aur@aur.archlinux.org/$pkg.git" HEAD:master 2>"$w/push.err" || {
    cat "$w/push.err" >&2
    die "push refused. Load the AUR key into the agent (ssh-add ~/.ssh/aur), then: scripts/publish-aur.sh $VERSION"
  }
  touch "$w/pushed"
  echo "pushed $pkg $VERSION"
}

# verify PKG: read a pushed package back from the AUR's own copy, not our clone. After pushing
# everything: the RPC has lagged a push by more than a minute (1.7.0), and stopping at the first
# slow read-back left the next package unpushed. Five minutes, then the git ref as a last word.
verify() {
  local pkg="$1" w="$W/$1"
  [ -f "$w/pushed" ] || return 0
  for _ in $(seq 1 60); do [ "$(served "$pkg")" = "$VERSION" ] && { echo "AUR serves $pkg $VERSION"; return 0; }; sleep 5; done
  # The AUR's git has the commit we pushed: the package is published, its API is just behind.
  if [ "$(git ls-remote "https://aur.archlinux.org/$pkg.git" HEAD 2>/dev/null | cut -f1)" = "$(git -C "$w/aur" rev-parse HEAD)" ]; then
    echo "publish-aur: the AUR's git has $pkg $VERSION; its API still says $(served "$pkg") (it catches up)" >&2
    return 0
  fi
  die "pushed $pkg, but the AUR serves $(served "$pkg") and its git is not at our commit"
}

# Both built before either is pushed: a desktop build that fails never leaves the AUR with sudostamp
# at the new version and the desktop at the old. (A push that fails after the first succeeded still
# can: run the script again, it skips what the AUR already serves.)
build sudostamp packaging/aur usr/lib/sudostamp/install.sh
build sudostamp-desktop packaging/aur-desktop usr/bin/sudostamp-desktop
push sudostamp
push sudostamp-desktop
verify sudostamp
verify sudostamp-desktop

# Keep the repository's copies in step (packaging/aur*/), through a merge request.
if [ "$(sed -n 's/^pkgver=//p' packaging/aur/PKGBUILD)" != "$VERSION" ] || \
   [ "$(sed -n 's/^pkgver=//p' packaging/aur-desktop/PKGBUILD)" != "$VERSION" ]; then
  B="packaging/aur-$VERSION"
  git fetch -q origin master
  git worktree add -q -b "$B" "$W/repo" origin/master
  for d in sudostamp:aur sudostamp-desktop:aur-desktop; do
    # Only what this run pushed (a package the AUR already served was not cloned).
    [ -f "$W/${d%%:*}/aur/PKGBUILD" ] || continue
    cp "$W/${d%%:*}/aur/PKGBUILD" "$W/${d%%:*}/aur/.SRCINFO" "$W/repo/packaging/${d#*:}/"
  done
  (cd "$W/repo" && git add packaging/aur packaging/aur-desktop && git commit -q -m "AUR: sudostamp $VERSION" && \
    git push -q -u origin "$B" -o merge_request.create -o merge_request.target=master \
      -o merge_request.remove_source_branch -o "merge_request.title=AUR: sudostamp $VERSION") || \
    echo "publish-aur: could not open the packaging/aur merge request (the AUR itself is updated)" >&2
  git worktree remove --force "$W/repo"; git branch -D "$B" >/dev/null 2>&1 || true
fi
