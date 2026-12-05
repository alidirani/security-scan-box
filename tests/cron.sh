#!/bin/sh
# Checks the cron schedule against the maintenance window and each scheduled ZAP job's budget guard.
# For every `run-scan <name> <limit>` line in ./cron:
#   - start + limit + 5m (the 2m kill grace + cleanup) must clear the 21:00-22:15 UTC window (CONTRACT);
#   - for a scheduled zap-* job, the cron <limit> must equal its job.conf RUN_LIMIT_MINUTES -- run-inner's
#     worst-case budget guard is keyed off RUN_LIMIT_MINUTES, so a cron <limit> that disagrees would
#     guard against the wrong number and could `timeout`-kill a run with no gates and no report.
# Runs on Linux as any user, no box, no ZAP. Run before a PR that changes cron or a zap job's budget:
# sh tests/cron.sh
set -u
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)
cron="$root/cron"
[ -r "$cron" ] || { echo "missing $cron" >&2; exit 2; }

pass=0
fail=0
check() { # check <what> <expected> <got>
    if [ "$2" = "$3" ]; then
        pass=$((pass + 1))
        echo "ok    $1"
    else
        fail=$((fail + 1))
        echo "FAIL  $1: expected [$2] got [$3]"
    fi
}

# a timeout duration ("240m", "2h", "90") -> whole minutes; "" if unparseable
to_min() {
    case "$1" in
        *h) case "${1%h}" in *[!0-9]*) echo "" ;; *) echo $(( ${1%h} * 60 )) ;; esac ;;
        *m) case "${1%m}" in *[!0-9]*) echo "" ;; *) echo "${1%m}" ;; esac ;;
        *[!0-9]*) echo "" ;;
        *) echo "$1" ;;
    esac
}

# The window 21:00-22:15 UTC is minutes [1260, 1335] of the day; a run occupies [start, start+limit+5].
WIN_START=1260
WIN_END=1335
GRACE=5

seen=0
while read -r mn hr _dom _mon _dow _user cmd arg1 arg2 _extra; do
    case "$mn" in '' | '#'* | SHELL=* | PATH=* | MAILTO=*) continue ;; esac
    [ "$cmd" = "/opt/security-scans/run-scan" ] || continue   # only run-scan rows are checked
    name=$arg1
    # the window math needs a plain numeric minute and hour; a step or range (*/30, 20-22) is an
    # unsupported expression for a run-scan row -- fail, don't silently skip it.
    case "$mn$hr" in
        *[!0-9]*)
            fail=$((fail + 1))
            echo "FAIL  $name: run-scan row has a non-numeric minute/hour ('$mn' '$hr'); window check can't handle it"
            continue ;;
    esac
    lm=$(to_min "$arg2")
    check "$name cron limit '$arg2' parses" present "$([ -n "$lm" ] && echo present || echo absent)"
    [ -n "$lm" ] || continue
    seen=$((seen + 1))
    start=$((hr * 60 + mn))
    end=$((start + lm + GRACE))
    if [ "$end" -lt "$WIN_START" ] || [ "$start" -gt "$WIN_END" ]; then overlap=no; else overlap=yes; fi
    check "$name run window clears 21:00-22:15Z (start=$start end=$end)" no "$overlap"
    case "$name" in
        zap-*)
            jc="$root/jobs/$name/job.conf"
            check "$name has a job.conf" present "$([ -r "$jc" ] && echo present || echo absent)"
            [ -r "$jc" ] || continue
            rlm=$(sed -n 's/^RUN_LIMIT_MINUTES=\([0-9][0-9]*\).*/\1/p' "$jc" | head -1)
            check "$name RUN_LIMIT_MINUTES set" present "$([ -n "$rlm" ] && echo present || echo absent)"
            check "$name cron <limit> == RUN_LIMIT_MINUTES" "$lm" "$rlm"
            ;;
    esac
done < "$cron"

check "at least one run-scan cron line checked" present "$([ "$seen" -ge 1 ] && echo present || echo absent)"
echo "cron: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
