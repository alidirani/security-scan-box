#!/bin/sh
# Checks lib/zap/findings.jq (the value-free findings summary from ZAP's traditional-json report.json)
# and lib/zap/changes.awk (the +/- diff keyed on plugin id + host). Runs on Linux as any user, no box,
# no ZAP; needs jq. Run before a PR that changes either file or the findings/changes generation in
# lib/zap/run-inner.sh: sh tests/zap-findings.sh
set -u
command -v jq > /dev/null 2>&1 || { echo "jq not found; skipping zap-findings test"; exit 0; }
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)
JQ="$root/lib/zap/findings.jq"
AWK="$root/lib/zap/changes.awk"
[ -r "$JQ" ] && [ -r "$AWK" ] || { echo "missing $JQ or $AWK" >&2; exit 2; }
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

# A report whose alert instances carry a uri, param, evidence and attack -- none of which may reach
# findings.txt -- and one alert name with a '|' and a newline, to prove they are squeezed to spaces so
# the six fields stay parseable.
cat > "$T/report.json" << 'EOF'
{ "@version": "2.17.0", "site": [
  { "@name": "https://app-stg.example.com", "@host": "app-stg.example.com",
    "alerts": [
      { "pluginid": "90022", "name": "Application Error Disclosure", "riskcode": "1", "confidence": "2", "count": "1",
        "instances": [ { "uri": "https://app-stg.example.com/x?token=SHOULD_NOT_LEAK", "param": "token", "evidence": "trace SHOULD_NOT_LEAK" } ] },
      { "pluginid": "10015", "name": "Cache-control\nis | odd", "riskcode": "0", "confidence": "1", "count": "5",
        "instances": [ { "uri": "https://app-stg.example.com/y", "evidence": "LEAKY" } ] }
    ] },
  { "@name": "https://api-stg.example.com", "@host": "api-stg.example.com",
    "alerts": [
      { "pluginid": "10015", "name": "Re-examine Cache-control Directives", "riskcode": "0", "confidence": "1", "count": "3",
        "instances": [ { "uri": "https://api-stg.example.com/z", "attack": "ATTACKSTRING" } ] }
    ] } ] }
EOF

out=$(jq -r -f "$JQ" "$T/report.json" | LC_ALL=C sort)
check "clean alert line (90022)" "1 | 2 | 90022 | Application Error Disclosure | app-stg.example.com | 1" \
    "$(printf '%s\n' "$out" | grep '| 90022 |')"
check "clean alert line (api-stg 10015)" "0 | 1 | 10015 | Re-examine Cache-control Directives | api-stg.example.com | 3" \
    "$(printf '%s\n' "$out" | grep 'api-stg')"
check "3 alerts -> 3 lines (newline in a name squeezed, not a new line)" "3" "$(printf '%s\n' "$out" | grep -c .)"
check "every line has 6 fields (a '|' in a name squeezed)" "" \
    "$(printf '%s\n' "$out" | awk -F' \\| ' 'NF != 6 { print NR ":" NF }')"
check "no uri/param/evidence/attack value leaks" "" \
    "$(printf '%s\n' "$out" | grep -E 'SHOULD_NOT_LEAK|LEAKY|ATTACKSTRING|token=|trace |/x|/y|/z' || true)"

check "no site -> empty" "" "$(echo '{"@version":"2.17.0"}' | jq -r -f "$JQ")"
check "empty alerts -> empty" "" "$(echo '{"site":[{"@host":"h","alerts":[]}]}' | jq -r -f "$JQ")"

# run-inner's validity gate (jq -e .) that decides have_report: an empty or invalid report.json is
# UNKNOWN, not a 0-alert report. jq exits 0 on empty input WITHOUT parsing, so [ -s ] + jq -e . is the
# gate, and a run with no valid report is failed (not an ok run that becomes the next baseline).
: > "$T/empty.json"
check "jq -e rejects an empty report.json" fail "$(jq -e . "$T/empty.json" > /dev/null 2>&1 && echo ok || echo fail)"
printf 'not json' > "$T/bad.json"
check "jq -e rejects an invalid report.json" fail "$(jq -e . "$T/bad.json" > /dev/null 2>&1 && echo ok || echo fail)"
printf '{"@version":"2.17.0","site":[]}' > "$T/ok0.json"
check "jq -e accepts a valid 0-alert report.json" ok "$(jq -e . "$T/ok0.json" > /dev/null 2>&1 && echo ok || echo fail)"

# changes.awk: previous vs current, keyed on plugin id + host (fields 3 and 5).
cat > "$T/prev" << 'EOF'
1 | 2 | 90022 | Application Error Disclosure | app-stg.example.com | 1
0 | 1 | 10015 | Re-examine Cache-control Directives | api-stg.example.com | 3
0 | 1 | 10016 | Something Gone | web-stg.example.com | 2
EOF
cat > "$T/cur" << 'EOF'
1 | 2 | 90022 | Application Error Disclosure | app-stg.example.com | 9
0 | 1 | 10015 | Re-examine Cache-control Directives | api-stg.example.com | 3
2 | 3 | 40012 | New High | app-stg.example.com | 1
EOF
# 40012 is new (+); 10016 is gone (-); 90022 is the same plugin+host though its count went 1->9
# (unchanged); 10015 is unchanged. "+" sorts before "-" under LC_ALL=C.
expc='+ 2 | 3 | 40012 | New High | app-stg.example.com | 1
- 0 | 1 | 10016 | Something Gone | web-stg.example.com | 2'
check "changes: new +, gone -, count-only change ignored" "$expc" \
    "$(awk -f "$AWK" "$T/prev" "$T/cur" | LC_ALL=C sort)"

# the same plugin id on a different host is a distinct finding
printf '0 | 1 | 10015 | C | host-a | 1\n' > "$T/p2"
printf '0 | 1 | 10015 | C | host-a | 1\n0 | 1 | 10015 | C | host-b | 1\n' > "$T/c2"
check "same plugin, new host is a new finding" "+ 0 | 1 | 10015 | C | host-b | 1" \
    "$(awk -f "$AWK" "$T/p2" "$T/c2")"

# no previous findings -> everything is new (the baseline path lives in run-inner, but the awk with an
# empty previous file must mark every current line +)
: > "$T/empty"
check "empty previous -> all current are +" "+ 0 | 1 | 10015 | C | host-a | 1" \
    "$(awk -f "$AWK" "$T/empty" "$T/p2")"

echo "zap-findings: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
