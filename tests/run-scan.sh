#!/bin/sh
# Regression tests for run-scan. They run on Linux as any user, without the box: a copy of
# run-scan with its paths moved into a temporary folder, and mocks for the box's boundaries (id,
# chown, ip, curl, docker, grep and sleep). Run: sh tests/run-scan.sh
set -u

here=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
real_grep=$(command -v grep)
real_id=$(command -v id)
real_sleep=$(command -v sleep)
mkdir -p "$T/bin" "$T/opt/jobs" "$T/trials" "$T/etc" "$T/reports"
sed -e "s#/opt/security-scans#$T/opt#" -e "s#/srv/security-scans/reports#$T/reports#" \
    -e "s#/srv/security-scans/running#$T/running#" -e "s#/srv/security-scans/trials#$T/trials#" \
    -e "s#/srv/security-scans/upload.log#$T/upload-out.log#" \
    -e "s#/etc/security-scans#$T/etc#" -e "s#/run/lock/security-scans.lock#$T/lock#" \
    "$here/../run-scan" > "$T/run-scan"
chmod 755 "$T/run-scan"
cp "$here/../box.conf" "$T/opt/box.conf"

# Mocks for the box's boundaries.
cat > "$T/bin/id" << EOF
#!/bin/sh
# Mock: run-scan runs as root.
if [ "\${1:-}" = -u ]; then echo 0; else exec $real_id "\$@"; fi
EOF
printf '#!/bin/sh\n# Mock: everything is root-owned already.\n' > "$T/bin/chown"
printf '#!/bin/sh\n# Mock: no waiting between egress checks.\n' > "$T/bin/sleep"
cat > "$T/bin/ip" << 'EOF'
#!/bin/sh
# Mock: MOCK_IP is ok (the default), vpn (a WireGuard-style wt0 interface too) or fail.
case ${MOCK_IP:-ok} in
fail) exit 1 ;;
vpn) printf '1: lo: <LOOPBACK>\n2: eth0: <UP>\n3: wt0: <UP>\n' ;;
*) printf '1: lo: <LOOPBACK>\n2: eth0: <UP>\n' ;;
esac
EOF
cat > "$T/bin/curl" << 'EOF'
#!/bin/sh
# Mock: the metadata service answers MOCK_OWN and Cloudflare's trace MOCK_SEEN; MOCK_CURL=fail fails.
[ "${MOCK_CURL:-}" != fail ] || exit 7
case "$*" in
*169.254.169.254*) echo "${MOCK_OWN:-192.0.2.10}" ;;
*cdn-cgi/trace*) printf 'fl=1\nip=%s\n' "${MOCK_SEEN:-192.0.2.10}" ;;
*) exit 7 ;;
esac
EOF
cat > "$T/bin/docker" << EOF
#!/bin/sh
# Mock: MOCK_DOCKER is none (the default), leftover (one container, removed), ps-fails or rm-fails.
case "\$1:\${MOCK_DOCKER:-none}" in
ps:ps-fails) exit 1 ;;
ps:none) ;;
ps:*) echo c0ffee ;;
rm:rm-fails) exit 1 ;;
rm:*) echo "\$*" >> "$T/docker-rm.log" ;;
esac
EOF
cat > "$T/bin/grep" << EOF
#!/bin/sh
# Mock: MOCK_GREP=fail makes the secret check's recursive greps fail; otherwise the real grep.
[ "\${MOCK_GREP:-}" != fail ] || [ "\$1" != -rl ] || exit 2
exec $real_grep "\$@"
EOF
chmod 755 "$T"/bin/*
PATH=$T/bin:$PATH
export PATH
# Mock upload (tested in tests/upload.sh): records its arguments; MOCK_UPLOAD=fail makes it fail.
cat > "$T/opt/upload" << EOF
#!/bin/sh
echo "\$*" >> "$T/upload.log"
echo "mock upload output: \$1" >&2
[ "\${MOCK_UPLOAD:-}" != fail ]
EOF
chmod 755 "$T/opt/upload"
: > "$T/upload.log"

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
scan() { # scan [VAR=value ...] <name> <limit>: one run-scan, with these mock settings
    vars=
    while [ $# -gt 2 ]; do
        vars="$vars $1"
        shift
    done
    env $vars "$T/run-scan" "$1" "$2" > /dev/null 2>&1
}
last() { tail -n 1 "$T/reports/runs.log"; }
state() { last | sed 's/^[^ ]* [^ ]* \(.*\) [0-9]*m [^ ]*$/\1/'; }
folder() { last | sed 's/.* //'; }
mode() { stat -c %a "$1" 2> /dev/null || echo none; }
trial() { # trial <name> <script body>
    printf '#!/bin/sh\n%s\n' "$2" > "$T/trials/$1.sh"
    chmod 755 "$T/trials/$1.sh"
}

trial ok 'echo hi > "$OUT/x.txt"'
scan trial-ok 1m
check "a clean run is ok" ok "$(state)"
check "its folder is published at 755" 755 "$(mode "$(folder)")"
check "running/ is 700 and empty afterwards" "700 0" "$(mode "$T/running") $(ls "$T/running" | wc -l)"

scan MOCK_IP=vpn trial-ok 1m
check "a VPN interface is refused" "refused egress" "$(state)"
check "...before the job runs (no folder)" - "$(folder)"
scan MOCK_IP=fail trial-ok 1m
check "interfaces that can't be listed are refused" "refused egress-unverified" "$(state)"
scan MOCK_SEEN=198.51.100.7 trial-ok 1m
check "traffic that Cloudflare sees from another IP is refused" "refused egress" "$(state)"
scan MOCK_CURL=fail trial-ok 1m
check "an IP that can't be read is refused" "refused egress-unverified" "$(state)"

trial slow "exec $real_sleep 600" # the real sleep: the mocked one returns at once
scan trial-slow 1s
check "a job past its limit is a timeout" timeout "$(state)"
trial fails 'exit 3'
scan trial-fails 1m
check "a failing job logs its exit code" "failed 3" "$(state)"

trial jwt 'echo "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2lnbmF0dXJlLWZvci10ZXN0aW5nLW9ubHk" > "$OUT/leak.txt"'
scan trial-jwt 1m
check "a JWT in the report quarantines the run" "failed secret-in-report" "$(state)"
check "the quarantined folder is 700" 700 "$(mode "$(folder)")"
check "SECRET-FOUND.txt names the file" "jwt: ./leak.txt" "$(grep '^jwt:' "$(folder)/SECRET-FOUND.txt")"
trial key 'echo "key example_live_0123456789abcdefABCD" > "$OUT/k.txt"'
scan trial-key 1m
check "a key of box.conf's KEY_PATTERN quarantines the run" "failed secret-in-report" "$(state)"
check "...and SECRET-FOUND.txt names the kind" "api key: ./k.txt" "$(grep '^api key:' "$(folder)/SECRET-FOUND.txt")"
trial gh 'p=gh; echo "token ${p}p_0123456789abcdefghijklmnopqrstuvwxyz" > "$OUT/g.txt"' # built at runtime: no token-shaped literal in the repo
scan trial-gh 1m
check "a GitHub token quarantines the run" "failed secret-in-report" "$(state)"
trial aws 'echo "id AKIAABCDEFGHIJKLMNOP" > "$OUT/a.txt"'
scan trial-aws 1m
check "an AWS access key ID quarantines the run" "failed secret-in-report" "$(state)"
printf 'TOKEN=not-a-real-secret-123\n' > "$T/etc/envjob.env"
printf '#!/bin/sh\n. "$ENV_FILE"\necho "$TOKEN" > "$OUT/oops.txt"\n' > "$T/opt/jobs/envjob.sh"
chmod 755 "$T/opt/jobs/envjob.sh"
scan envjob 1m
check "a value from the job's env file quarantines the run" "failed secret-in-report" "$(state)"
scan MOCK_GREP=fail trial-ok 1m
check "a secret check that fails quarantines the run" "failed secret-in-report" "$(state)"
check "...and SECRET-FOUND.txt says so" "jwt: grep failed" "$(grep '^jwt:' "$(folder)/SECRET-FOUND.txt")"

scan MOCK_DOCKER=leftover trial-ok 1m
check "a leftover container is removed and the run stays ok" "ok rm -f c0ffee" "$(state) $(tail -n 1 "$T/docker-rm.log")"
scan MOCK_DOCKER=ps-fails trial-ok 1m
check "a failed container lookup is failed cleanup" "failed cleanup" "$(state)"
check "...and its folder stays 700" 700 "$(mode "$(folder)")"
scan MOCK_DOCKER=rm-fails trial-ok 1m
check "a failed container removal is failed cleanup" "failed cleanup" "$(state)"

trial block 'echo hi > "$OUT/x.txt"; mkdir -p "'"$T"'/reports/trial-block/$(date -u +%F)/x"'
scan trial-block 1m
check "a failed move to reports/ is failed publish" "failed publish" "$(state)"
check "...and the log points into running/" "$T/running" "$(dirname "$(folder)")"

chmod 755 "$T/running"
scan trial-ok 1m
check "a loosened running/ is set back to 700" 700 "$(mode "$T/running")"

# $SCOPE: run-scan hands every job the shared exclusion-list folder (scope/exclusions.txt).
trial scope 'echo "$SCOPE" > "$OUT/scope.txt"; echo "$SCAN_IP" > "$OUT/ip.txt"; echo "$SCAN_UA" > "$OUT/ua.txt"'
scan trial-scope 1m
check "run-scan passes SCOPE as the shared scope folder" "$T/opt/scope" "$(cat "$(folder)/scope.txt" 2> /dev/null)"
check "...SCAN_IP as the box's own address, from the egress check" 192.0.2.10 "$(cat "$(folder)/ip.txt" 2> /dev/null)"
check "...and SCAN_UA naming the job" "security-scans (trial-scope)" "$(cat "$(folder)/ua.txt" 2> /dev/null)"

mv "$T/opt/box.conf" "$T/opt/box.conf.off"
n=$(wc -l < "$T/reports/runs.log")
"$T/run-scan" trial-ok 1m > /dev/null 2>&1
check "no box.conf: nothing runs (exit 2, no runs.log line)" "2 $n" "$? $(wc -l < "$T/reports/runs.log")"
mv "$T/opt/box.conf.off" "$T/opt/box.conf"

# Uploads (CONTRACT.md, "Results bucket"): a published run of a job in the repo goes to upload with
# its state and times; trials, quarantined runs and failed cleanups don't; a failed upload of an ok
# run is "failed upload", and any worse state stays.
printf '#!/bin/sh\necho hi > "$OUT/x.txt"\n' > "$T/opt/jobs/okjob.sh"
printf '#!/bin/sh\nexit 3\n' > "$T/opt/jobs/failjob.sh"
chmod 755 "$T/opt/jobs/okjob.sh" "$T/opt/jobs/failjob.sh"
uploads() { wc -l < "$T/upload.log"; }
times_ok() { # the last upload's two last arguments, start and end, are UTC timestamps
    ts='[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z'
    # shellcheck disable=SC2046 # split the logged arguments on purpose
    set -- $(tail -n 1 "$T/upload.log")
    shift $(($# - 2))
    for t in "$1" "$2"; do
        # shellcheck disable=SC2254 # $ts is a pattern on purpose
        case $t in $ts) ;; *) echo no && return ;; esac
    done
    echo yes
}
n=$(uploads)
scan okjob 1m
check "an ok run of a repo job is offered for upload once" "ok $((n + 1))" "$(state) $(uploads)"
check "...with its job, folder and state" "okjob $(folder) ok" "$(tail -n 1 "$T/upload.log" | cut -d' ' -f1-3)"
check "...and its start and end times" yes "$(times_ok)"
n=$(uploads)
scan trial-ok 1m
check "a trial is never uploaded" "$n" "$(uploads)"
scan envjob 1m
check "a quarantined run is never uploaded" "failed secret-in-report $n" "$(state) $(uploads)"
scan MOCK_DOCKER=rm-fails okjob 1m
check "a run whose cleanup failed is never uploaded" "failed cleanup $n" "$(state) $(uploads)"
scan MOCK_UPLOAD=fail okjob 1m
check "a failed upload turns an ok run into failed upload" "failed upload" "$(state)"
check "...and its output is kept in a root-only log" "600 yes" \
    "$(mode "$T/upload-out.log") $(grep -q '^mock upload output: okjob$' "$T/upload-out.log" && echo yes)"
scan MOCK_UPLOAD=fail failjob 1m
check "...but a failed run keeps its own state" "failed 3" "$(state)"
check "...after it was offered for upload" "failjob $(folder) failed 3" "$(tail -n 1 "$T/upload.log" | cut -d' ' -f1-4)"

echo "run-scan: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
