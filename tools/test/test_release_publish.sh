#!/usr/bin/env bash
# The signing and publishing end of the tag pipeline, with stand-ins for GitLab (curl) and for
# rr-sign (sudo), and a throwaway installer key:
#   1. publish-gitlab.sh uploads the signed files and creates the Release under release.sh's names;
#   2. it uploads nothing off the tag, with a missing file, a bad signature or an existing Release,
#      or with an SBOM that is missing, unlisted, malformed or about another file;
#   3. .gitlab-ci.yml: the sign job runs the one rr-sign command, hands on files only when rr-sign
#      signed (exit 0 or 3), and it and publish-gitlab run on version tags only;
#   4. .gitlab-ci.yml: the sign job needs every job of a tag pipeline that gates a release;
#   5. run-ci-job.sh plays a job that only becomes manual after its needs, once;
#   6. the release files name no private host (the repository is public).
# What it cannot show: GitLab's API with a job token, or how GitLab schedules these jobs.
#
#   tools/test/test_release_publish.sh      (needs python3-yaml and ssh-keygen)
set -euo pipefail
cd "$(dirname "$0")/../.."
SRC=$PWD
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
fail() { echo "test_release_publish: FAIL: $*" >&2; exit 1; }
R="$W/repo"; BIN="$W/bin"; D="$W/signed"
mkdir -p "$R/scripts" "$R/keys" "$BIN" "$D"
cp scripts/publish-gitlab.sh scripts/sbom.py "$R/scripts/"
grep '^RELEASE_CERT=' scripts/release.sh > "$R/scripts/release.sh"
ssh-keygen -q -t ed25519 -N '' -C test -f "$W/key"
printf 'sudostamp-release namespaces="sudostamp-release" %s\n' "$(cut -d' ' -f1,2 "$W/key.pub")" > "$R/keys/allowed_signers"

echo apk > "$D/sudostamp-v9.9.9.apk"; echo setup > "$D/sudostamp-setup.sh"; echo map > "$D/mapping-v9.9.9.txt"
A=sudostamp-v9.9.9.apk.cdx.json; H=sudostamp-setup.cdx.json
sbom() {  # sbom OUT NAME SUBJECT-FILE: the smallest document sbom.py accepts, about SUBJECT-FILE
  python3 -I - "$D/$1" "$2" "$(sha256sum < "$D/$3" | cut -d' ' -f1)" <<'PY'
import json, sys
out, name, sha = sys.argv[1:]
json.dump({"bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": "urn:uuid:00000000-0000-0000-0000-000000000000",
           "version": 1, "metadata": {"timestamp": "2026-01-01T00:00:00Z", "component": {
               "type": "application", "bom-ref": "s", "name": name, "version": "9.9.9",
               "hashes": [{"alg": "SHA-256", "content": sha}]}},
           "components": [{"type": "library", "bom-ref": "c", "name": "c", "version": "1", "scope": "excluded"}],
           "dependencies": [{"ref": "s", "dependsOn": []}]}, open(out, "w"))
PY
}
sbom "$A" SudoStamp sudostamp-v9.9.9.apk; sbom "$H" sudostamp-setup.sh sudostamp-setup.sh
resum() {  # resum [LEFT-OUT]: SHA256SUMS over the files as they are now
  local f list=()
  for f in sudostamp-v9.9.9.apk sudostamp-setup.sh "$A" "$H"; do [ "$f" = "${1:-}" ] || list+=("$f"); done
  (cd "$D" && sha256sum "${list[@]}" > SHA256SUMS)
}
sign_file() { rm -f "$D/$1.sig"; ssh-keygen -Y sign -q -f "$W/key" -n sudostamp-release "$D/$1"; }
resum; sign_file sudostamp-setup.sh; sign_file SHA256SUMS
cp -r "$D" "$W/good"

# GitLab: page N of the release list is $FAKE/page.N (default empty), with the status in code.N (200)
# and X-Next-Page from next.N (empty); with $FAKE/endless every page names a next one. Records every
# argument, every request's headers and every write.
cat > "$BIN/curl" <<'SH'
#!/bin/sh
printf '%s\n' "$@" >> "$FAKE/argv"
out=; upload=; data=; status=; auth=; hdr=
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out=$2; shift ;; -D) hdr=$2; shift ;; -w) status=1; shift ;; --upload-file) upload=$2; shift ;; --data-binary) data=${2#@}; shift ;;
    -H) case "$2" in @*) h=$(cat "${2#@}"); stat -c %a "${2#@}" >> "$FAKE/modes" ;; *) h=$2 ;; esac
        case "$h" in JOB-TOKEN:*) auth=$h ;; esac; shift ;;
    -*) ;; *) url=$1 ;;
  esac
  shift
done
echo "$auth" >> "$FAKE/auth"
if [ -n "$status" ] && [ -z "$upload$data" ]; then
  echo "$url" >> "$FAKE/reads"
  case "$url" in *'/releases?per_page=100&page='*) n=${url##*=} ;; *) printf 404; exit 0 ;; esac
  code=$(cat "$FAKE/code.$n" 2>/dev/null || echo 200)
  [ "$code" != 000 ] || { printf 000; exit 7; }
  next=$(cat "$FAKE/next.$n" 2>/dev/null || true); [ ! -e "$FAKE/endless" ] || next=$((n + 1))
  printf 'HTTP/2 %s\r\nx-next-page: %s\r\n\r\n' "$code" "$next" > "$hdr"
  cat "$FAKE/page.$n" > "$out" 2>/dev/null || echo '[]' > "$out"
  printf %s "$code"
else
  echo "$url" >> "$FAKE/writes"; [ -z "$data" ] || cp "$data" "$FAKE/release.json"
fi
SH
chmod 755 "$BIN/curl"
TOKEN=token-that-must-not-reach-argv  # allowlist-secret: a stand-in
publish() {  # publish [TAG-OF-THE-PIPELINE]
  local rc=0
  : > "$W/writes"; : > "$W/reads"; : > "$W/argv"; : > "$W/auth"; : > "$W/modes"
  PATH="$BIN:$PATH" FAKE="$W" CI_COMMIT_TAG="${1-v9.9.9}" CI_API_V4_URL=https://gl/api/v4 CI_PROJECT_ID=1 \
    CI_PROJECT_URL=https://gl/p CI_JOB_TOKEN=$TOKEN bash "$R/scripts/publish-gitlab.sh" 9.9.9 "$D" > "$W/log" 2>&1 || rc=$?
  if grep -qF "$TOKEN" "$W/argv"; then fail "the job token is in curl's arguments"; fi
  return "$rc"
}
reset() { rm -rf "$D"; cp -r "$W/good" "$D"; rm -f "$W/endless" "$W"/page.* "$W"/code.* "$W"/next.*; echo '[{"tag_name":"v9.9.8"}]' > "$W/page.1"; }
refused() {  # refused WHAT MESSAGE [TAG]
  if publish "${3-v9.9.9}"; then fail "published $1"; fi
  grep -qF "$2" "$W/log" || fail "wrong refusal for $1: $(cat "$W/log")"
  [ ! -s "$W/writes" ] || fail "wrote to GitLab while refusing $1"
}

# 1. publishes
reset
publish || fail "publish-gitlab failed: $(cat "$W/log")"
P=https://gl/api/v4/projects/1
want="$(for f in sudostamp-v9.9.9.apk sudostamp-setup.sh sudostamp-setup.sh.sig SHA256SUMS SHA256SUMS.sig mapping-v9.9.9.txt "$A" "$H"; do echo "$P/packages/generic/sudostamp/9.9.9/$f"; done; echo "$P/releases")"
[ "$(cat "$W/writes")" = "$want" ] || fail "wrote: $(cat "$W/writes")"
[ "$(cat "$W/reads")" = "$P/releases?per_page=100&page=1" ] || fail "asked: $(cat "$W/reads")"
[ "$(sort -u "$W/auth")" = "JOB-TOKEN: $TOKEN" ] || fail "a request went without the job token"
[ "$(sort -u "$W/modes")" = 600 ] || fail "the token file is not 0600"
python3 -I - "$W/release.json" <<'PY' || fail "the Release is not what release.sh's readers expect"
import json, sys
r = json.load(open(sys.argv[1]))
assert r["tag_name"] == "v9.9.9"
assert [l.get("direct_asset_path") for l in r["assets"]["links"]] == [
    "/sudostamp.apk", "/sudostamp-setup.sh", "/sudostamp-setup.sh.sig", "/SHA256SUMS", "/SHA256SUMS.sig", None,
    "/sudostamp.apk.cdx.json", "/sudostamp-setup.cdx.json"]
# The SBOM links: release.sh's names, each pointing at the uploaded file of that name.
pkg = "https://gl/api/v4/projects/1/packages/generic/sudostamp/9.9.9/"
assert [(l["name"], l["url"], l["link_type"]) for l in r["assets"]["links"][6:]] == [
    (n, pkg + n, "other") for n in ("sudostamp-v9.9.9.apk.cdx.json", "sudostamp-setup.cdx.json")]
PY

if grep -q 'upload failed' "$W/release.json"; then fail "a complete release is described as partial"; fi
# rr-sign exit 3: published all the same, and said in the log and on the Release.
reset; echo 'SIGNED, but the AUR or Play upload failed: test' > "$D/PARTIAL"
publish || fail "publish-gitlab refused a partial release: $(cat "$W/log")"
[ "$(cat "$W/writes")" = "$want" ] || fail "a partial release wrote: $(cat "$W/writes")"
grep -qF 'SIGNED, but the AUR or Play upload failed: test' "$W/log" || fail "PARTIAL was not printed"
python3 -I -c 'import json,sys
sys.exit(not json.load(open(sys.argv[1]))["description"].endswith("\n\nAUR or Play upload failed at release time; see the pipeline"))' \
  "$W/release.json" || fail "the Release does not say the upload failed"

# 2. refusals
refused "from a branch pipeline" "not the v9.9.9 tag pipeline" ""
refused "from another tag's pipeline" "not the v9.9.9 tag pipeline" v9.9.8
rm "$D/SHA256SUMS.sig"; refused "without a signature file" "SHA256SUMS.sig is missing"
reset; echo tampered > "$D/sudostamp-v9.9.9.apk"; refused "a replaced APK" "does not match the files"
reset; echo tampered > "$D/sudostamp-setup.sh"
resum
refused "a replaced installer" "does not verify"
reset; echo '[{"tag_name":"v9.9.9"}]' > "$W/page.1"; refused "over an existing Release" "already exists"
two_pages() { reset; echo 2 > "$W/next.1"; echo '[{"tag_name":"v9.9.7"}]' > "$W/page.2"; }
two_pages; echo '[{"tag_name":"v9.9.9"}]' > "$W/page.2"; refused "over a Release on page 2" "already exists"
two_pages; publish || fail "did not publish with the tag on neither of two pages: $(cat "$W/log")"
[ "$(cat "$W/reads")" = "$(printf '%s\n' "$P/releases?per_page=100&page=1" "$P/releases?per_page=100&page=2")" ] || fail "asked: $(cat "$W/reads")"
[ "$(cat "$W/writes")" = "$want" ] || fail "after two pages, wrote: $(cat "$W/writes")"
for n in 1 2; do
  for code in 403 404 500; do two_pages; echo "$code" > "$W/code.$n"; refused "after HTTP $code on page $n" "page $n of the releases answered HTTP $code"; done
done
reset; echo 000 > "$W/code.1"; refused "when GitLab cannot be reached" "cannot list the releases"
reset; echo 'not json' > "$W/page.1"; refused "with an unreadable release list" "is unreadable"
reset; : > "$W/endless"; refused "past 50 pages" "more than 50 pages"
[ "$(wc -l < "$W/reads")" = 50 ] || fail "read $(wc -l < "$W/reads") pages before giving up"
# A listed name that only a regex would take for the APK's: each dot replaced by another character.
reset; twin=sudostamp-v9x9x9xapk; cp "$D/sudostamp-v9.9.9.apk" "$D/$twin"
(cd "$D" && sha256sum "$twin" sudostamp-setup.sh "$A" "$H" > SHA256SUMS); sign_file SHA256SUMS
refused "with only a look-alike of the APK listed" "SHA256SUMS does not list sudostamp-v9.9.9.apk"
# The SBOMs. Where the files or SHA256SUMS change on purpose, they are listed and signed again, so
# that the refusal is the one named and not the checksum's or the signature's.
for s in "$A" "$H"; do
  reset; rm "$D/$s"; refused "without $s" "$s is missing"
  reset; resum "$s"; sign_file SHA256SUMS; refused "with $s unlisted" "SHA256SUMS does not list $s"
  reset; echo '{"bomFormat": "CycloneDX"}' > "$D/$s"; resum; sign_file SHA256SUMS
  refused "a malformed $s" "$s is not a well-formed SBOM"
done
reset; sbom "$A" SudoStamp sudostamp-setup.sh; resum; sign_file SHA256SUMS
refused "an APK SBOM about another file" "$A does not name sudostamp-v9.9.9.apk"
reset; sbom "$H" sudostamp-setup.sh sudostamp-v9.9.9.apk; resum; sign_file SHA256SUMS
refused "an installer SBOM about another file" "$H does not name sudostamp-setup.sh"

# 3. the CI file
python3 -I - "$SRC/.gitlab-ci.yml" "$W/sign.sh" <<'PY' || fail ".gitlab-ci.yml does not define the release jobs as expected"
import sys, yaml
ci = yaml.safe_load(open(sys.argv[1]))
tag = ci[".release_tag"]["if"]
assert tag == r"$CI_COMMIT_TAG =~ /^v[0-9]+\.[0-9]+\.[0-9]+$/", "release tag rule"
never = {"if": '$CI_PIPELINE_SOURCE == "schedule"', "when": "never"}
sign, pub = ci["sign"], ci["publish-gitlab"]
assert sign["rules"] == [never, {"if": tag, "when": "manual", "allow_failure": True}], "sign rules"
assert pub["rules"] == [never, {"if": tag}], "publish-gitlab rules"
assert sign["tags"] == ["release-sign"], "sign tags"
assert sign["resource_group"] == "release" and ci["build-a"]["resource_group"] == "release"
assert [n["job"] for n in pub["needs"]] == ["sign"], "needs"
assert ci["build-a"]["artifacts"]["paths"] == ["dist-a/"], "build-a artifacts"
assert not {"build-b", "agree"} & set(ci), "old jobs"
assert "release-build]" not in str([j.get("tags") for j in ci.values() if isinstance(j, dict)])
# The same images as rr-sign's build (its Dockerfile and config aur_image).
assert ci["image"].endswith("7a0b2bc7e1372bb05ee361fb79e8a9e822df47343b8716253b3bbaa75060653e")
assert ci["build-a-srcinfo"]["image"].endswith("375a401bb3c6376b37f40b6dfa25067db37ec78d0b7af67ae6315f43a0184a9d")
open(sys.argv[2], "w").write("set -eo pipefail\n" + "\n".join(sign["script"]))
PY
# 4. sign waits for every gate. Which jobs a version tag's pipeline runs is worked out from their
# rules; a condition or a keyword this does not know fails, so that someone decides what it means.
python3 -I - "$SRC/.gitlab-ci.yml" <<'PY' || fail "the sign job does not wait for every gating job of a tag pipeline"
import sys, yaml
ci = yaml.safe_load(open(sys.argv[1]))
# A push of a version tag: is each `if` true?
on_tag = {
    '$CI_PIPELINE_SOURCE == "schedule"': False,
    ci[".release_tag"]["if"]: True,
    r'$CI_COMMIT_BRANCH =~ /^release\/[0-9]+\.[0-9]+\.[0-9]+$/': False,
    '$CI_COMMIT_BRANCH == "master" && $CI_PIPELINE_SOURCE == "push"': False,
    '$CI_COMMIT_BRANCH == "master"': False,
    '$CI_PIPELINE_SOURCE == "schedule" && $CHECK_REPRODUCIBLE == "1"': False,
}
# The one template; of its jobs only semgrep-sast runs here, and the file overrides it.
assert ci["include"] == [{"template": "Jobs/SAST.gitlab-ci.yml"}], "a new include: are its jobs gates?"

def inherited(name, key):
    job = ci[name]
    if key in job:
        return job[key]
    parents = job.get("extends", [])
    for p in reversed([parents] if isinstance(parents, str) else parents):
        value = inherited(p, key)
        if value is not None:
            return value
    return None

def runs_on_tag(name):
    assert inherited(name, "only") is None and inherited(name, "except") is None, name + ": only/except"
    rules = inherited(name, "rules")
    if rules is None:
        return True
    for r in rules:
        if "if" in r:
            assert r["if"] in on_tag, "%s: unknown rule %r" % (name, r["if"])
            if not on_tag[r["if"]]:
                continue
        return r.get("when") != "never"
    return False

keywords = {"stages", "workflow", "include", "variables", "image", "default", "cache"}
tag_jobs = {n for n in ci if n not in keywords and not n.startswith(".") and runs_on_tag(n)}
# Not gates of `sign`: itself; publish-gitlab, which follows it; reproducible, which compares the
# published Release (manual and allowed to fail, or it could not be left out).
not_gates = {"sign", "publish-gitlab", "reproducible"}
assert {"when": "manual", "allow_failure": True}.items() <= ci["reproducible"]["rules"][1].items(), "reproducible"
needs = ci["sign"]["needs"]
assert all(set(n) == {"job", "artifacts"} and n["artifacts"] is False for n in needs), "sign needs: optional or with artifacts"
have = {n["job"] for n in needs}
gates = tag_jobs - not_gates
assert have == gates, "sign lacks %s, has extra %s" % (sorted(gates - have), sorted(have - gates))
PY
sed -i "s#/var/lib/rr-out/#$W/rr-out/#" "$W/sign.sh"
cat > "$BIN/sudo" <<'SH'
#!/bin/sh
echo "$*" >> "$FAKE/sudo.log"
cat > "$FAKE/sudo.stdin"
exit "$RC"
SH
chmod 755 "$BIN/sudo"
mkdir -p "$W/rr-out/9.9.9" "$W/job/dist-signed"; echo signed > "$W/rr-out/9.9.9/SHA256SUMS"
for rc in 0 3 2; do
  echo stale > "$W/job/dist-signed/from-an-earlier-tag"; : > "$W/sudo.log"
  got=0; rm -f "$W/job/dist-signed/PARTIAL"; (cd "$W/job" && PATH="$BIN:$PATH" FAKE="$W" RC=$rc CI_COMMIT_TAG=v9.9.9 CI_PIPELINE_ID=77 bash "$W/sign.sh" <<< "the rest of the runner's script" > "$W/log") || got=$?
  [ ! -s "$W/sudo.stdin" ] || fail "rr-sign can read the job's stdin"
  [ "$got" = "$rc" ] || fail "the sign job exits $got when rr-sign exits $rc"
  [ "$(cat "$W/sudo.log")" = "-n -u signer /usr/local/sbin/rr-sign sudostamp 9.9.9 77" ] || fail "sign ran: $(cat "$W/sudo.log")"
  case "$rc" in 0) expect=SHA256SUMS ;; 3) expect=$'PARTIAL\nSHA256SUMS' ;; *) expect= ;; esac
  if [ "$rc" = 3 ]; then
    banner='SIGNED, but the AUR or Play upload failed: the GitLab Release will still be created; finish AUR/Play by hand, see docs/RELEASING.md'
    [ "$(cat "$W/job/dist-signed/PARTIAL")" = "$banner" ] && grep -qxF "$banner" "$W/log" || fail "exit 3 is quiet"
  fi
  [ "$(LC_ALL=C ls "$W/job/dist-signed")" = "$expect" ] || fail "after rr-sign exit $rc, dist-signed holds: $(ls "$W/job/dist-signed")"
done
# 5. run-ci-job.sh: glab answers with the next status in $W/statuses each time the job is read.
cp scripts/run-ci-job.sh "$R/scripts/"
cat > "$BIN/glab" <<'SH'
#!/bin/sh
next() { head -1 "$FAKE/statuses"; sed -i 1d "$FAKE/statuses"; }
case "$*" in
  *'/pipelines?ref='*) echo '[{"id":7}]' ;;
  *'/pipelines/7/jobs'*) echo "[{\"name\":\"sign\",\"id\":5,\"status\":\"$(next)\"}]" ;;
  *'/jobs/5/play') echo play >> "$FAKE/plays" ;;
  *'/jobs/5') echo "{\"status\":\"$(next)\"}" ;;
esac
SH
printf '#!/bin/sh\nexit 0\n' > "$BIN/sleep"
chmod 755 "$BIN/glab" "$BIN/sleep"
ci_job() {  # ci_job EXIT PLAYS STATUS...
  want_rc=$1 want_plays=$2; shift 2
  printf '%s\n' "$@" > "$W/statuses"; : > "$W/plays"
  got=0; PATH="$BIN:$PATH" FAKE="$W" bash "$R/scripts/run-ci-job.sh" v9.9.9 sign 1 > "$W/log" 2>&1 || got=$?
  [ "$got" = "$want_rc" ] || fail "run-ci-job exits $got, not $want_rc, for $*: $(cat "$W/log")"
  [ "$(wc -l < "$W/plays")" = "$want_plays" ] || fail "run-ci-job played $(wc -l < "$W/plays") times, not $want_plays, for $*"
}
ci_job 0 1 manual success
ci_job 0 1 created manual success   # waiting for its needs
ci_job 0 1 manual manual success    # GitLab still says manual just after the play
ci_job 1 0 created skipped          # a need failed
ci_job 0 0 success
# 6. A public repository. The brackets keep these patterns from matching this file itself.
if git -C "$SRC" grep -nIiE 'CT1[0-9][0-9]|release-[r]unner|prox[m]ox' > "$W/log"; then
  fail "a private host is named: $(cat "$W/log")"
fi
# The infrastructure's name is older than the tag pipeline elsewhere (release.sh's secrets checkout): only its own files.
{ cat "$SRC"/scripts/{publish-gitlab,release-build,release-lib,release-srcinfo,run-ci-job}.sh
  sed -n '/^# ---- the tag pipeline/,/^release-check:/p' "$SRC/.gitlab-ci.yml"
  sed -n '/^### From the tag pipeline/,/^## 3\./p' "$SRC/docs/RELEASING.md"; } > "$W/release-text"
grep -q '^sign:' "$W/release-text" && grep -q '^### From the tag pipeline' "$W/release-text" || fail "the release sections moved"
if grep -niE 'home[l]ab' "$W/release-text" > "$W/log"; then fail "the release files name private infrastructure: $(cat "$W/log")"; fi
echo "test_release_publish: ok"
