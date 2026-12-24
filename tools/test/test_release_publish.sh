#!/usr/bin/env bash
# The signing and publishing end of the tag pipeline, with stand-ins for GitLab (curl) and for
# rr-sign (sudo), and a throwaway installer key:
#   1. publish-gitlab.sh uploads the signed files and creates the Release under release.sh's names;
#   2. it uploads nothing off the tag, with a missing file, a bad signature or an existing Release;
#   3. .gitlab-ci.yml: the sign job runs the one rr-sign command, hands on files only when rr-sign
#      signed (exit 0 or 3), and it and publish-gitlab run on version tags only;
#   4. .gitlab-ci.yml: the sign job needs every job of a tag pipeline that gates a release;
#   5. run-ci-job.sh plays a job that only becomes manual after its needs, once.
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
cp scripts/publish-gitlab.sh "$R/scripts/"
grep '^RELEASE_CERT=' scripts/release.sh > "$R/scripts/release.sh"
ssh-keygen -q -t ed25519 -N '' -C test -f "$W/key"
printf 'sudostamp-release namespaces="sudostamp-release" %s\n' "$(cut -d' ' -f1,2 "$W/key.pub")" > "$R/keys/allowed_signers"

echo apk > "$D/sudostamp-v9.9.9.apk"; echo setup > "$D/sudostamp-setup.sh"; echo map > "$D/mapping-v9.9.9.txt"
(cd "$D" && sha256sum sudostamp-v9.9.9.apk sudostamp-setup.sh > SHA256SUMS)
for f in sudostamp-setup.sh SHA256SUMS; do ssh-keygen -Y sign -q -f "$W/key" -n sudostamp-release "$D/$f"; done
cp -r "$D" "$W/good"

# GitLab: answers the release list, records every write.
cat > "$BIN/curl" <<'SH'
#!/bin/sh
out=; upload=; data=
while [ $# -gt 0 ]; do
  case "$1" in -o) out=$2; shift ;; --upload-file) upload=$2; shift ;; --data-binary) data=${2#@}; shift ;; -H) shift ;; -*) ;; *) url=$1 ;; esac
  shift
done
case "$url" in
  *'/releases?per_page=100') cat "$FAKE/releases" > "$out" ;;
  *) echo "$url" >> "$FAKE/writes"; [ -z "$data" ] || cp "$data" "$FAKE/release.json" ;;
esac
SH
chmod 755 "$BIN/curl"
publish() {  # publish [TAG-OF-THE-PIPELINE]
  : > "$W/writes"
  PATH="$BIN:$PATH" FAKE="$W" CI_COMMIT_TAG="${1-v9.9.9}" CI_API_V4_URL=https://gl/api/v4 CI_PROJECT_ID=1 \
    CI_PROJECT_URL=https://gl/p CI_JOB_TOKEN=t bash "$R/scripts/publish-gitlab.sh" 9.9.9 "$D" > "$W/log" 2>&1
}
reset() { rm -rf "$D"; cp -r "$W/good" "$D"; echo '[{"tag_name":"v9.9.8"}]' > "$W/releases"; }
refused() {  # refused WHAT MESSAGE [TAG]
  if publish "${3-v9.9.9}"; then fail "published $1"; fi
  grep -qF "$2" "$W/log" || fail "wrong refusal for $1: $(cat "$W/log")"
  [ ! -s "$W/writes" ] || fail "wrote to GitLab while refusing $1"
}

# 1. publishes
reset
publish || fail "publish-gitlab failed: $(cat "$W/log")"
P=https://gl/api/v4/projects/1
want="$(for f in sudostamp-v9.9.9.apk sudostamp-setup.sh sudostamp-setup.sh.sig SHA256SUMS SHA256SUMS.sig mapping-v9.9.9.txt; do echo "$P/packages/generic/sudostamp/9.9.9/$f"; done; echo "$P/releases")"
[ "$(cat "$W/writes")" = "$want" ] || fail "wrote: $(cat "$W/writes")"
python3 -I - "$W/release.json" <<'PY' || fail "the Release is not what release.sh's readers expect"
import json, sys
r = json.load(open(sys.argv[1]))
assert r["tag_name"] == "v9.9.9"
assert [l.get("direct_asset_path") for l in r["assets"]["links"]] == [
    "/sudostamp.apk", "/sudostamp-setup.sh", "/sudostamp-setup.sh.sig", "/SHA256SUMS", "/SHA256SUMS.sig", None]
PY

# 2. refusals
refused "from a branch pipeline" "not the v9.9.9 tag pipeline" ""
refused "from another tag's pipeline" "not the v9.9.9 tag pipeline" v9.9.8
rm "$D/SHA256SUMS.sig"; refused "without a signature file" "SHA256SUMS.sig is missing"
reset; echo tampered > "$D/sudostamp-v9.9.9.apk"; refused "a replaced APK" "does not match the files"
reset; echo tampered > "$D/sudostamp-setup.sh"
(cd "$D" && sha256sum sudostamp-v9.9.9.apk sudostamp-setup.sh > SHA256SUMS)
refused "a replaced installer" "does not verify"
reset; echo '[{"tag_name":"v9.9.9"}]' > "$W/releases"; refused "over an existing Release" "already exists"
reset; echo 'not json' > "$W/releases"; refused "with an unreadable release list" "already exists"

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
exit "$RC"
SH
chmod 755 "$BIN/sudo"
mkdir -p "$W/rr-out/9.9.9" "$W/job/dist-signed"; echo signed > "$W/rr-out/9.9.9/SHA256SUMS"
for rc in 0 3 2; do
  echo stale > "$W/job/dist-signed/from-an-earlier-tag"; : > "$W/sudo.log"
  got=0; (cd "$W/job" && PATH="$BIN:$PATH" FAKE="$W" RC=$rc CI_COMMIT_TAG=v9.9.9 CI_PIPELINE_ID=77 bash "$W/sign.sh") || got=$?
  [ "$got" = "$rc" ] || fail "the sign job exits $got when rr-sign exits $rc"
  [ "$(cat "$W/sudo.log")" = "-n -u signer /usr/local/sbin/rr-sign sudostamp 9.9.9 77" ] || fail "sign ran: $(cat "$W/sudo.log")"
  if [ "$rc" = 2 ]; then expect=; else expect=SHA256SUMS; fi
  [ "$(ls "$W/job/dist-signed")" = "$expect" ] || fail "after rr-sign exit $rc, dist-signed holds: $(ls "$W/job/dist-signed")"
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
echo "test_release_publish: ok"
