#!/bin/sh
# Regression tests for upload and upload.list (CONTRACT.md, "Results bucket"). They run on Linux as
# any user, without the box or AWS: a copy of upload with its paths moved into a temporary folder,
# and mocks for id and docker. The docker mock records what the container would get: its arguments,
# the staged files and the meta.json. Run: sh tests/upload.sh (needs python3 for the JSON check)
set -u

here=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
real_id=$(command -v id)
mkdir -p "$T/bin" "$T/opt" "$T/etc" "$T/reports" "$T/tmp"
sed -e "s#/opt/security-scans#$T/opt#" -e "s#/srv/security-scans/reports#$T/reports#" \
    -e "s#/etc/security-scans#$T/etc#" -e "s#/tmp/security-scans-upload#$T/tmp/stage#" \
    "$here/../upload" > "$T/upload"
chmod 755 "$T/upload"
cp "$here/../box.conf" "$T/opt/box.conf"

cat > "$T/bin/id" << EOF
#!/bin/sh
# Mock: upload runs as root.
if [ "\${1:-}" = -u ]; then echo 0; else exec $real_id "\$@"; fi
EOF
cat > "$T/bin/docker" << EOF
#!/bin/sh
# Mock: "run" records its arguments, the files after "sh" (what the container uploads, in order),
# the staged folder's listing and the staged meta.json. MOCK_DOCKER is ok (the default), fail,
# print-key (an access key ID on stderr, then a failure) or hang-ps (the cleanup's "ps" never
# answers). "ps" lists nothing.
if [ "\$1" != run ]; then
    [ "\${MOCK_DOCKER:-ok}" != hang-ps ] || exec sleep 600
    exit 0
fi
printf '%s\n' "\$*" > "$T/docker-args"
seen=
files=
for a in "\$@"; do
    case \$a in *:/up:ro) stage=\${a%:/up:ro} ;; esac
    [ -z "\$seen" ] || files="\$files \$a"
    [ "\$a" != sh ] || seen=1
done
printf '%s\n' "\$files" > "$T/docker-files"
ls -A "\$stage" | tr '\n' ' ' > "$T/docker-staged"
cp "\$stage/meta.json" "$T/meta-sent.json"
case \${MOCK_DOCKER:-ok} in
fail) exit 1 ;;
print-key)
    echo "An error occurred for AKIAABCDEFGHIJKLMNOP" >&2
    exit 254
    ;;
esac
EOF
chmod 755 "$T"/bin/*
PATH=$T/bin:$PATH
export PATH

printf 'cafe0123456789abcdef0123456789abcdef0123 2026-11-04T10:00:00Z\n' > "$T/opt/DEPLOYED"
cat > "$T/opt/upload.list" << 'EOF'
# a comment line
okjob     staging   findings.txt changes.txt summary.md
metaonly  box
dupjob    prod      a.txt
dupjob    prod      b.txt
notarget
badname   prod      report.json
EOF
printf 'AWS_ACCESS_KEY_ID=not-a-real-key-id\n' > "$T/etc/_results.env"

pass=0
fail=0
check() { # check <what> <expected> <got>
    if [ "$2" = "$3" ]; then
        pass=$((pass + 1))
        echo "ok    $1"
    else
        fail=$((fail + 1))
        echo "FAIL  $1: expected [$2], got [$3]"
    fi
}
rundir() { # rundir <job> <folder> [mode]: a published run folder of <job>
    d=$T/reports/$1/$2
    mkdir -p "$d"
    chmod "${3:-755}" "$d"
    echo "$d"
}
up() { # up <args>: one upload; prints its exit status, and forgets the last docker call first
    rm -f "$T/docker-args" "$T/docker-files" "$T/docker-staged" "$T/meta-sent.json"
    env ${MOCK:-} "$T/upload" "$@" > "$T/stdout" 2> "$T/stderr"
    echo $?
}
called() { if [ -e "$T/docker-args" ]; then echo yes; else echo no; fi; }
has() { if grep -qF -- "$2" "$1" 2> /dev/null; then echo yes; else echo no; fi; }
start=2026-11-08T06:00:01Z
end=2026-11-08T06:41:12Z

# A run-scan call: the listed files that exist as regular files, then meta.json, nothing else.
d=$(rundir okjob 2026-11-08)
echo finding > "$d/findings.txt"
echo summary > "$d/summary.md"
echo log > "$d/run.log"
echo '{"evidence":"x"}' > "$d/report.json"
ln -s /etc/hostname "$d/changes.txt"
check "a published ok run uploads" 0 "$(up okjob "$d" ok $start $end)"
check "...the listed regular files, then meta.json last" " findings.txt summary.md meta.json" "$(cat "$T/docker-files")"
check "...and stages nothing else (no run.log, no report, no symlink)" "findings.txt meta.json summary.md " \
    "$(cat "$T/docker-staged")"
check "...under box/<job>/<run>/" yes "$(has "$T/docker-args" "PREFIX=box/okjob/2026-11-08")"
check "...in box.conf's bucket and region" "yes yes" \
    "$(has "$T/docker-args" "BUCKET=example-security-results") $(has "$T/docker-args" "AWS_DEFAULT_REGION=us-east-1")"
check "...with the key only through --env-file" yes "$(has "$T/docker-args" "--env-file $T/etc/_results.env")"
check "...never the key's value on the command line" no "$(has "$T/docker-args" not-a-real-key-id)"
check "...from a read-only mount of the staged copies" yes "$(has "$T/docker-args" ':/up:ro')"
check "...in a read-only container without capabilities" yes \
    "$(grep -q -- '--read-only' "$T/docker-args" && grep -q -- '--cap-drop ALL' "$T/docker-args" && echo yes)"
check "...with the AWS CLI pinned by digest" yes "$(has "$T/docker-args" 'public.ecr.aws/aws-cli/aws-cli@sha256:')"
check "...as single PUTs, never aws s3 cp (multipart needs kms:Decrypt)" "yes no" \
    "$(has "$T/docker-args" 's3api put-object') $(has "$T/docker-args" 's3 cp')"
want='{"schema":1,"source":"box","tool":"okjob","version":"security-scan-box cafe012","target":"staging",'
want=$want'"commit":"cafe0123456789abcdef0123456789abcdef0123","run":"okjob/2026-11-08",'
want=$want"\"start\":\"$start\",\"end\":\"$end\",\"result\":\"ok\",\"files\":[\"findings.txt\",\"summary.md\"]}"
check "meta.json has the run's fields, from run-scan and the repo" "$want" "$(cat "$d/meta.json")"
check "...is valid JSON" ok "$(python3 -I -c 'import json, sys; json.load(open(sys.argv[1])); print("ok")' "$d/meta.json")"
check "...is what the container got" "$want" "$(cat "$T/meta-sent.json")"
check "...and every login can read it" 644 "$(stat -c %a "$d/meta.json")"

# By hand: a retry reuses the run's meta.json.
check "a retry by hand uploads the same run again" "0  findings.txt summary.md meta.json" \
    "$(up okjob "$d") $(cat "$T/docker-files")"
d2=$(rundir okjob 2026-11-08.2)
echo finding > "$d2/findings.txt"
check "a retry of a run without meta.json is refused" "1 no" "$(up okjob "$d2") $(called)"
printf '{"schema":1,"files":["findings.txt","run.log"]}\n' > "$d2/meta.json"
echo log > "$d2/run.log"
check "a meta.json naming an unlisted file is refused" "1 no" "$(up okjob "$d2") $(called)"

# What never leaves the box.
q=$(rundir okjob 2026-11-09 700)
echo finding > "$q/findings.txt"
check "a root-only (quarantined) run is refused" "1 no" "$(up okjob "$q" ok $start $end) $(called)"
check "...and gets no meta.json" no "$(if [ -e "$q/meta.json" ]; then echo yes; else echo no; fi)"
t=$(rundir trial-x 2026-11-08)
check "a trial is refused" "1 no" "$(up trial-x "$t" ok $start $end) $(called)"
check "a folder outside the job's reports is refused" "1 no" \
    "$(up okjob "$T/reports/okjob/../metaonly/2026-11-08" ok $start $end) $(called)"
check "another job's folder is refused" "1 no" "$(up okjob "$(rundir metaonly 2026-11-10)" ok $start $end) $(called)"
mkdir -p "$T/elsewhere/2026-11-11" && chmod 755 "$T/elsewhere/2026-11-11"
ln -s "$T/elsewhere/2026-11-11" "$T/reports/okjob/2026-11-11"
check "a symlinked run folder is refused" "1 no" "$(up okjob "$T/reports/okjob/2026-11-11" ok $start $end) $(called)"
check "a quarantined state is refused" "1 no" \
    "$(up okjob "$(rundir okjob 2026-11-12)" 'failed secret-in-report' $start $end) $(called)"
check "a malformed time is refused" "1 no" "$(up okjob "$(rundir okjob 2026-11-13)" ok yesterday $end) $(called)"
check "run-scan's folder numbers go past .99" 0 "$(up okjob "$(rundir okjob 2026-11-17.100)" ok $start $end)"
check "...but only digits, from 1" "1 1" \
    "$(up okjob "$(rundir okjob 2026-11-17.1x)" ok $start $end) $(up okjob "$(rundir okjob 2026-11-17.0)" ok $start $end)"
check "a timeout uploads" 0 "$(up okjob "$(rundir okjob 2026-11-14)" timeout $start $end)"
check "...and so does a failed run" 0 "$(up okjob "$(rundir okjob 2026-11-15)" 'failed 3' $start $end)"
check "...with its state in meta.json" yes "$(has "$T/meta-sent.json" '"result":"failed 3"')"

# upload.list's rules, as upload applies them.
m=$(rundir metaonly 2026-11-08)
echo x > "$m/x.txt"
check "a job with no files uploads meta.json only" "0  meta.json" "$(up metaonly "$m" ok $start $end) $(cat "$T/docker-files")"
check "...with its target" yes "$(has "$m/meta.json" '"target":"box","commit"')"
u=$(rundir unlisted 2026-11-08)
echo x > "$u/x.txt"
check "a job upload.list doesn't name uploads meta.json only" "0  meta.json" \
    "$(up unlisted "$u" ok $start $end) $(cat "$T/docker-files")"
check "...with the target -" yes "$(has "$u/meta.json" '"target":"-"')"
check "a job with two lines is refused" "1 no" "$(up dupjob "$(rundir dupjob 2026-11-08)" ok $start $end) $(called)"
check "a line without a target is refused" "1 no" "$(up notarget "$(rundir notarget 2026-11-08)" ok $start $end) $(called)"
b=$(rundir badname 2026-11-08)
echo '{}' > "$b/report.json"
check "a listed raw report is refused" "1 no" "$(up badname "$b" ok $start $end) $(called)"

# Failures.
cp "$T/opt/box.conf" "$T/box.conf.good"
printf 'RESULTS_BUCKET="bucket; rm -rf /"\nRESULTS_REGION=us-east-1\n' > "$T/opt/box.conf"
check "a bucket name that isn't one is refused" "1 no" "$(up okjob "$d") $(called)"
cp "$T/box.conf.good" "$T/opt/box.conf"
mv "$T/etc/_results.env" "$T/etc/_results.env.off"
check "no key file: refused before docker" "1 no" "$(up okjob "$d") $(called)"
k=$(rundir okjob 2026-11-16)
echo finding > "$k/findings.txt"
check "...but run-scan's call still leaves the run's meta.json" "1 no yes" \
    "$(up okjob "$k" ok $start $end) $(called) $(if [ -f "$k/meta.json" ]; then echo yes; else echo no; fi)"
mv "$T/etc/_results.env.off" "$T/etc/_results.env"
check "...so a retry by hand recovers the run once the key is back" "0  findings.txt meta.json" \
    "$(up okjob "$k") $(cat "$T/docker-files")"
check "a failed upload exits 1" 1 "$(MOCK=MOCK_DOCKER=fail up okjob "$d")"
MOCK=MOCK_DOCKER=print-key up okjob "$d" > /dev/null
check "an access key ID in the CLI's output is masked" "no yes" \
    "$(has "$T/stderr" AKIAABCDEFGHIJKLMNOP) $(has "$T/stderr" 'AKIA****************')"
t0=$(date +%s)
rc=$(MOCK=MOCK_DOCKER=hang-ps up okjob "$d")
check "a Docker that hangs in the cleanup can't hold upload (bounded, ~10 s)" "0 yes" \
    "$rc $(if [ $(($(date +%s) - t0)) -lt 30 ]; then echo yes; else echo no; fi)"
check "no staging folder is left behind, even then" 0 "$(ls -A "$T/tmp" | wc -l)"

# The real upload.list: every job in jobs/ has exactly one line, every line names a job, every
# target and file follows the rules (summary names only: no raw report, run.log or SECRET-FOUND.txt).
real=$here/../upload.list
bad=
for j in "$here"/../jobs/*.sh; do
    j=$(basename "$j" .sh)
    [ "$(awk -v j="$j" '$1 == j' "$real" | wc -l)" -eq 1 ] || bad="$bad $j:lines"
done
for j in $(awk '!/^#/ && NF { print $1 }' "$real"); do
    [ -f "$here/../jobs/$j.sh" ] || bad="$bad $j:no-job"
done
for t in $(awk '!/^#/ && NF { print $2 }' "$real"); do
    case $t in '' | *[!a-z0-9+,-]*) bad="$bad target:$t" ;; esac
done
for f in $(awk '!/^#/ && NF { for (i = 3; i <= NF; i++) print $i }' "$real"); do
    case $f in [a-z0-9]*.txt | [a-z0-9]*.md) ;; *) bad="$bad file:$f" ;; esac
    case ${f%.*} in *[!a-z0-9-]*) bad="$bad file:$f" ;; esac
done
check "the repo's upload.list follows its rules" "" "$bad"

echo "upload: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
