#!/usr/bin/env bash
# Attach the files rr-sign signed to the GitLab Release of X.Y.Z (CI job publish-gitlab, tag
# pipelines only). CI signs nothing: this uploads what it is given, after checking it verifies, under
# the names and permanent links release.sh uses (the README, the app, Obtainium, check-channels.sh
# and verify-reproducible.sh read those).
#
#   scripts/publish-gitlab.sh X.Y.Z DIR
#
# Needs: curl, ssh-keygen, python3 and GitLab CI's own variables (CI_JOB_TOKEN among them).
set -euo pipefail
cd "$(dirname "$0")/.."
die() { echo "publish-gitlab: $*" >&2; exit 1; }
VERSION="${1:-}"; DIR="${2:-}"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] && [ -n "$DIR" ] || die "usage: scripts/publish-gitlab.sh X.Y.Z DIR"
TAG="v$VERSION"
[ "${CI_COMMIT_TAG:-}" = "$TAG" ] || die "this is not the $TAG tag pipeline"
: "${CI_API_V4_URL:?}" "${CI_PROJECT_ID:?}" "${CI_PROJECT_URL:?}" "${CI_JOB_TOKEN:?}"

FILES=("sudostamp-$TAG.apk" sudostamp-setup.sh sudostamp-setup.sh.sig SHA256SUMS SHA256SUMS.sig "mapping-$TAG.txt"
  "sudostamp-$TAG.apk.cdx.json" sudostamp-setup.cdx.json)
for f in "${FILES[@]}"; do [ -s "$DIR/$f" ] || die "$DIR/$f is missing: nothing was published"; done
for f in "sudostamp-$TAG.apk" sudostamp-setup.sh "sudostamp-$TAG.apk.cdx.json" sudostamp-setup.cdx.json; do
  # Compared as text: in a regex the dots of the name would match any character.
  awk -v n="$f" 'length($1) == 64 && $1 !~ /[^0-9a-f]/ && $0 == $1 "  " n { found = 1 } END { exit !found }' \
    "$DIR/SHA256SUMS" || die "SHA256SUMS does not list $f"
done
(cd "$DIR" && sha256sum -c --quiet SHA256SUMS) || die "SHA256SUMS does not match the files"
for f in sudostamp-setup.sh SHA256SUMS; do
  ssh-keygen -Y verify -f keys/allowed_signers -I sudostamp-release -n sudostamp-release -s "$DIR/$f.sig" \
    < "$DIR/$f" >/dev/null 2>&1 || die "the signature over $f does not verify against keys/allowed_signers"
done
# The SBOMs: well formed, and each about the file beside it (signed with it, through SHA256SUMS).
for f in "sudostamp-$TAG.apk" sudostamp-setup.sh; do
  sbom="${f%.sh}.cdx.json"   # sudostamp-vX.Y.Z.apk.cdx.json, sudostamp-setup.cdx.json
  python3 -I scripts/sbom.py check "$DIR/$sbom" >/dev/null || die "$sbom is not a well-formed SBOM"
  python3 -I scripts/sbom.py names "$DIR/$sbom" "$(sha256sum < "$DIR/$f" | cut -d' ' -f1)" || die "$sbom does not name $f"
done

# rr-sign exit 3: what it signed is good and is published all the same, with a note saying so.
PARTIAL=""
if [ -f "$DIR/PARTIAL" ]; then cat "$DIR/PARTIAL"; PARTIAL=1; fi

API="$CI_API_V4_URL/projects/$CI_PROJECT_ID"
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
# The token goes to curl in a 0600 file: an argument is readable in /proc by anything in the container.
(umask 077; printf 'JOB-TOKEN: %s\n' "$CI_JOB_TOKEN" > "$W/auth")
# Before any upload: the registry accepts a second file under the same name, which would replace
# what an existing Release's links serve. Asked by name, so no page limit hides an old one. Only a
# 404 means there is none: any other answer stops here.
TAG_URL=$(python3 -I -c 'import sys,urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$TAG")
code=$(curl -sS -H @"$W/auth" -o /dev/null -w '%{http_code}' "$API/releases/$TAG_URL") || \
  die "cannot ask for the $TAG Release: nothing was uploaded"
case "$code" in
  404) ;;
  200) die "a GitLab Release for $TAG already exists: nothing was uploaded" ;;
  *) die "asking for the $TAG Release answered HTTP $code: nothing was uploaded" ;;
esac

PKG="$API/packages/generic/sudostamp/$VERSION"
for f in "${FILES[@]}"; do
  curl -fsS -H @"$W/auth" --upload-file "$DIR/$f" "$PKG/$f" >/dev/null || die "upload of $f failed"
done
APK_SHA=$(awk -v f="sudostamp-$TAG.apk" '$2==f{print $1}' "$DIR/SHA256SUMS")
CERT=$(sed -n 's/^RELEASE_CERT="\(.*\)"$/\1/p' scripts/release.sh)
python3 -I - "$TAG" "$CI_PROJECT_URL" "$PKG" "$APK_SHA" "$CERT" "$(cat keys/allowed_signers)" "$PARTIAL" > "$W/release.json" <<'PY'
import json, sys
tag, url, pkg, apk_sha, cert, signers, partial = sys.argv[1:]
perm = url + "/-/releases/permalink/latest/downloads"
notes = f"""**Phone:** `sudostamp-{tag}.apk` (SHA-256 `{apk_sha}`), signed by the release key `{cert}`.

**Computer** -- download, verify, run:
```
curl -fsSLO {perm}/sudostamp-setup.sh
curl -fsSLO {perm}/sudostamp-setup.sh.sig
echo '{signers}' > sudostamp.signers
ssh-keygen -Y verify -f sudostamp.signers -I sudostamp-release -n sudostamp-release -s sudostamp-setup.sh.sig < sudostamp-setup.sh && sudo bash sudostamp-setup.sh
```
(`SHA256SUMS` is signed the same way.)

**Supply chain:** `sudostamp-{tag}.apk.cdx.json` and `sudostamp-setup.cdx.json` are CycloneDX SBOMs, listed in the signed `SHA256SUMS`.

Changes: [CHANGELOG.md]({url}/-/blob/{tag}/CHANGELOG.md)."""
if partial:
    notes += "\n\nAUR or Play upload failed at release time; see the pipeline"
def link(name, path=None, kind="other"):
    d = {"name": name, "url": f"{pkg}/{name}", "link_type": kind}
    if path:
        d["direct_asset_path"] = path
    return d
print(json.dumps({"tag_name": tag, "name": f"SudoStamp {tag}", "description": notes, "assets": {"links": [
    link(f"sudostamp-{tag}.apk", "/sudostamp.apk", "package"),
    link("sudostamp-setup.sh", "/sudostamp-setup.sh", "package"),
    link("sudostamp-setup.sh.sig", "/sudostamp-setup.sh.sig"),
    link("SHA256SUMS", "/SHA256SUMS"),
    link("SHA256SUMS.sig", "/SHA256SUMS.sig"),
    link(f"mapping-{tag}.txt"),
    link(f"sudostamp-{tag}.apk.cdx.json", "/sudostamp.apk.cdx.json"),
    link("sudostamp-setup.cdx.json", "/sudostamp-setup.cdx.json"),
]}}))
PY
curl -fsS -H @"$W/auth" -H "Content-Type: application/json" --data-binary "@$W/release.json" "$API/releases" >/dev/null || \
  die "creating the Release failed"
echo "publish-gitlab: $CI_PROJECT_URL/-/releases/$TAG"
