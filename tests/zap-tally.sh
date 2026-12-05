#!/bin/sh
# Checks lib/zap/tally-counts.awk -- the per-host summary run-inner.sh gate 6a writes to
# request-counts.txt from the deny-writes response tally. Fixture tallies: empty, a clean mix, one
# 429, and 403 + 5xx. Also checks the 429 total that drives the gate decision. Runs on Linux as any
# user, no box, no ZAP. Run before a PR that changes the tally gate in lib/zap/run-inner.sh or
# lib/zap/tally-counts.awk: sh tests/zap-tally.sh
set -u
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)
AWK="$root/lib/zap/tally-counts.awk"
[ -r "$AWK" ] || { echo "missing $AWK" >&2; exit 2; }
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT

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

# empty tally -> empty summary (6a fails the run closed on this separately; here we pin the awk output)
printf '' > "$T/empty"
check "empty tally -> no output" "" "$(awk -f "$AWK" "$T/empty")"

# clean: two hosts, all 200s
printf 'a.test 200\na.test 200\nb.test 200\n' > "$T/clean"
check "clean per-host responses" \
    "a.test responses=2 429=0 403=0 5xx=0 blocked=0 block_failed=0
b.test responses=1 429=0 403=0 5xx=0 blocked=0 block_failed=0" \
    "$(awk -f "$AWK" "$T/clean" | sort)"

# one 429: the summary counts it, and the gate's 429 total is 1 (would fail the run)
printf 'a.test 200\na.test 429\n' > "$T/c429"
check "429 counted in summary" "a.test responses=2 429=1 403=0 5xx=0 blocked=0 block_failed=0" "$(awk -f "$AWK" "$T/c429")"
check "429 total drives the gate" "1" "$(awk '$2 == 429 {n++} END {print n + 0}' "$T/c429")"

# 403 + 5xx surfaced (500 and 503 both count as 5xx; 404/429 do not)
printf 'a.test 403\na.test 500\na.test 503\na.test 404\na.test 200\n' > "$T/c5xx"
check "403 and 5xx counted" "a.test responses=5 429=0 403=1 5xx=2 blocked=0 block_failed=0" "$(awk -f "$AWK" "$T/c5xx")"
check "clean tally has 429 total 0" "0" "$(awk '$2 == 429 {n++} END {print n + 0}' "$T/c5xx")"

# host-scoped 429 gate (lib/zap/gate-429.awk): the gate fails on 429s from NON-exempt hosts only;
# exempt hosts' 429s stay in the per-host summary (tally-counts.awk) and request-counts.txt.
GATE="$root/lib/zap/gate-429.awk"
[ -r "$GATE" ] || { echo "missing $GATE" >&2; exit 2; }

# (a) an exempt host's 429 does NOT fail the gate (count 0), but IS still reported in the summary
printf 'api-stg.example.com 429\napi-stg.example.com 200\napp-stg.example.com 200\n' > "$T/exempt"
check "exempt-host 429 not gate-counted (passes)" "0" \
    "$(awk -v exempt='api-stg.example.com' -f "$GATE" "$T/exempt")"
check "exempt-host 429 still reported in summary" "api-stg.example.com responses=2 429=1 403=0 5xx=0 blocked=0 block_failed=0" \
    "$(awk -f "$AWK" "$T/exempt" | grep '^api-stg')"

# (b) a non-exempt host's 429 fails the gate, even with another host exempt (api-stg exempt, app-stg not)
printf 'app-stg.example.com 429\napi-stg.example.com 429\n' > "$T/mixed429"
check "non-exempt-host 429 gate-counted (fails)" "1" \
    "$(awk -v exempt='api-stg.example.com' -f "$GATE" "$T/mixed429")"

# no exemption set -> zero tolerance (zap-prod): every 429 is gate-counted
check "no exemption: every 429 gate-counted (2)" "2" \
    "$(awk -v exempt='' -f "$GATE" "$T/mixed429")"

# multiple exempt hosts (space-separated) all skip
printf 'a 429\nb 429\nc 429\n' > "$T/multi"
check "multiple exempt hosts all skip (1 left)" "1" \
    "$(awk -v exempt='a b' -f "$GATE" "$T/multi")"

# BLOCKED attempts: the host allow-list neutralized off-scope requests (sendingRequest wrote
# "<host> BLOCKED"). They count as blocked=<n>, NOT as responses, and never as a 429/403/5xx.
printf 'auth0.test BLOCKED\nauth0.test BLOCKED\na.test 200\n' > "$T/blk"
check "blocked attempts counted separately, not as responses" \
    "a.test responses=1 429=0 403=0 5xx=0 blocked=0 block_failed=0
auth0.test responses=0 429=0 403=0 5xx=0 blocked=2 block_failed=0" \
    "$(awk -f "$AWK" "$T/blk" | sort)"

# a BLOCK-FAILED attempt (every off-scope rewrite threw) is counted as block_failed, never as a
# response or a blocked; run-inner's gate 6a fails the run on it (grep ' BLOCK-FAILED$' on the tally).
printf 'auth0.test BLOCK-FAILED\na.test 200\n' > "$T/bf"
check "block-failed counted separately (not a response)" \
    "a.test responses=1 429=0 403=0 5xx=0 blocked=0 block_failed=0
auth0.test responses=0 429=0 403=0 5xx=0 blocked=0 block_failed=1" \
    "$(awk -f "$AWK" "$T/bf" | sort)"

# off-scope detective (lib/zap/offscope.awk): a real RESPONSE from a host not in the allow-list fails
# the run (the host-block let a third party answer); a BLOCKED attempt (the block working) does not.
OFF="$root/lib/zap/offscope.awk"
[ -r "$OFF" ] || { echo "missing $OFF" >&2; exit 2; }
printf 'auth0.test BLOCKED\napp.test 200\n' > "$T/blk-ok"
check "a blocked off-scope attempt passes the detective" "" \
    "$(awk -v allow='app.test' -f "$OFF" "$T/blk-ok")"
printf 'auth0.test 200\napp.test 200\n' > "$T/off-resp"
check "an off-scope response is flagged (block failed)" "auth0.test(1) " \
    "$(awk -v allow='app.test' -f "$OFF" "$T/off-resp")"
check "an in-scope response is not flagged" "" \
    "$(awk -v allow='app.test auth0.test' -f "$OFF" "$T/off-resp")"

echo "zap-tally: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
