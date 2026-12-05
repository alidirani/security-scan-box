#!/bin/sh
# Checks the generated ZAP plan keeps the scan AND the bearer on our hosts: a look-alike domain
# (https://<host>.evil.example/) must match neither the context includePaths nor the bearer
# replacer's url. Runs lib/zap/run-inner.sh in ZAP_DRYRUN mode (no ZAP, no Auth0, no network), with
# its paths moved into a temp dir. Needs jq. Run before a PR that changes lib/zap/ or a job's
# hosts.txt: sh tests/zap-plan.sh
set -u
command -v jq > /dev/null 2>&1 || { echo "jq not found; skipping zap-plan test"; exit 0; }

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/job/specs" "$T/scope"

# a copy of run-inner.sh with its absolute paths moved into the temp dir
sed -e "s#^OUT=/out#OUT=$T/out#" \
    -e "s#^JOBD=/job#JOBD=$T/job#" \
    -e "s#^SCOPE_FILE=/scope/exclusions.txt#SCOPE_FILE=$T/scope/exclusions.txt#" \
    -e "s#^PLAN=/tmp/zap-plan.yaml#PLAN=$T/plan.yaml#" \
    -e "s#^HAR=/tmp/zap-history.har#HAR=$T/har#" \
    -e "s#^EXRE=/tmp/zap-exre#EXRE=$T/exre#" \
    -e "s#^SPECS_OUT=/tmp/specs#SPECS_OUT=$T/fspecs#" \
    -e "s#^NH=/tmp/zap-hosts.norm#NH=$T/nh#" \
    -e "s#^TALLY=/tmp/zap-reqtally#TALLY=$T/tally#" \
    "$root/lib/zap/run-inner.sh" > "$T/run-inner.sh"

printf '/live/\n/api/billing/payment\n' > "$T/scope/exclusions.txt"
cat > "$T/job/job.conf" << EOF
MODE=active
AUTH=1
AUTH0_DOMAIN=example.auth0.com
AUTH0_CLIENT_ID=cid
AUTH0_REALM=testrealm
AUTH0_AUDIENCE=https://api
SCAN_USERNAME=scan@example.com
BALANCE_URL=https://app-stg.example.com/billing/balance
SPIDER_BUDGET=4
ACTIVESCAN_MAXDURATION=1
PASSIVE_MAXDURATION=1
EOF
printf 'https://app-stg.example.com/\n' > "$T/job/hosts.txt"
printf 'https://app-stg.example.com/health\n' > "$T/job/seeds.txt"
printf 'spec.json https://app-stg.example.com\n' > "$T/job/openapi.map"
printf '{"openapi":"3.0.0","info":{"title":"t","version":"1"},"paths":{"/health":{"get":{}}}}' > "$T/job/specs/spec.json"

plan=$(SCAN_UA='security-scans (test)' ZAP_DRYRUN=1 sh "$T/run-inner.sh" 2> /dev/null)
drc=$?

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

# the bearer replacer's url (the only url value that begins with ^( ); and the first includePath
repl=$(printf '%s\n' "$plan" | sed -n "s/^ *url: '\(\^(.*\)'\$/\1/p" | head -1)
inc=$(printf '%s\n' "$plan" | awk '/includePaths:/{f=1;next} /excludePaths:/{f=0} f' | sed -n "s/^ *- '\(.*\)'\$/\1/p" | head -1)
check "dry-run exits 3 (not a silent ok)" 3 "$drc"
check "bearer replacer url present" present "$([ -n "$repl" ] && echo present || echo absent)"
check "context includePath present" present "$([ -n "$inc" ] && echo present || echo absent)"

m() { printf '%s' "$1" | grep -Eq "$2"; echo $?; }   # 0 = matches, 1 = no match
la='https://app-stg.example.com.evil.example/x'
ok='https://app-stg.example.com/x'
[ -z "$repl" ] || {
    check "replacer rejects look-alike host" 1 "$(m "$la" "$repl")"
    check "replacer accepts real host" 0 "$(m "$ok" "$repl")"
}
[ -z "$inc" ] || {
    check "context include rejects look-alike host" 1 "$(m "$la" "$inc")"
    check "context include accepts real host" 0 "$(m "$ok" "$inc")"
}

# preventive default-deny-writes + rate cap (this job sets no rate knobs, so defaults apply)
has() { printf '%s\n' "$plan" | grep -q "$1" && echo present || echo absent; }
check "deny-writes httpsender script added"   present "$(has 'name: deny-writes')"
check "deny-writes script enabled"            present "$(has 'action: enable')"
check "deny-writes rewrites non-read methods" present "$(printf '%s\n' "$plan" | grep -q 'm !== "GET"' && echo present || echo absent)"
check "deny-writes tallies responses (counts gate)" present "$(printf '%s\n' "$plan" | grep -q 'zap-reqtally' && echo present || echo absent)"
check "deny-writes tally append is atomic (O_APPEND)" present "$(printf '%s\n' "$plan" | grep -q 'StandardOpenOption' && echo present || echo absent)"
# host allow-list (this PR): any off-scope host is blocked before it leaves ZAP
hasp() { printf '%s\n' "$plan" | grep -qF -- "$1" && echo present || echo absent; }   # fixed-string
check "deny-writes injects the in-scope host allow-list" present "$(hasp 'var ALLOWED = {')"
check "...with the job's in-scope host on it"            present "$(hasp '"app-stg.example.com":1')"
check "deny-writes blocks an off-scope host"             present "$(hasp 'if (!ALLOWED[host])')"
check "...to a DNS-dead sink so nothing egresses"        present "$(hasp 'blocked.invalid')"
check "...stripping the whole header (no bearer travels)" present "$(hasp 'setMessage(')"
check "deny-writes records a blocked attempt"            present "$(hasp 'BLOCKED')"
check "responseReceived skips the sink"                  present "$(hasp 'host === SINK')"
check "...via a fresh HttpRequestHeader first (no bearer carried)" present "$(hasp 'new HRH("GET"')"
check "...lower-casing the host before the allow-list lookup" present "$(hasp 'toLowerCase()')"
check "deny-writes fails closed if every rewrite throws" present "$(hasp 'BLOCK-FAILED')"
check "active scan threadPerHost defaulted"   present "$(has 'threadPerHost: 1')"
check "active scan delayInMs defaulted"        present "$(has 'delayInMs: 300')"
check "active scan hostPerScan pinned to 1"   present "$(has 'scanner\.hostPerScan=1$')"
check "active scan injects X-ZAP-Scan-ID"     present "$(has 'injectPluginIdInHeader: true')"
check "spider serialized (threadCount 1)"     present "$(has 'threadCount: 1')"
check "non-functional requestWaitTime dropped" absent  "$(has 'requestWaitTime')"

# node --check the generated deny-writes script so a syntax-broken copy can't be committed: a
# broken script still loads but throws at request time, so only the detective method gate would
# catch it — after a write has already left ZAP. node v24 errors on an unknown file extension
# before parsing, so the temp file ends in .js. Skips (with a note) when node is absent.
if command -v node > /dev/null 2>&1; then
    js=$(printf '%s\n' "$plan" | awk '/^      inline: \|$/{f=1;next} f&&/^  - type: script$/{f=0} f{sub(/^        /,"");print}')
    if [ -z "$js" ]; then
        fail=$((fail + 1)); echo "FAIL  deny-writes inline JS not extracted from the plan"
    else
        printf '%s\n' "$js" > "$T/deny-writes.js"
        node --check "$T/deny-writes.js" 2> /dev/null; rc=$?
        check "deny-writes script is valid JS (node --check)" 0 "$rc"
        # a deliberately broken copy must be rejected, so the check can't silently pass everything
        { printf '%s\n' "$js"; echo '}'; } > "$T/deny-writes.broken.js"
        node --check "$T/deny-writes.broken.js" 2> /dev/null; rc=$?
        check "node --check rejects a syntax-broken copy" 1 "$rc"
    fi
else
    echo "note  node not found; skipping deny-writes syntax check"
fi

# fail-closed regex: pin run-inner.sh's ignored_re against real ZAP warning lines and benign ones,
# so it keeps catching a silently-ignored directive and doesn't fire on normal output.
ire=$(sed -n "s/^ignored_re='\(.*\)'\$/\1/p" "$root/lib/zap/run-inner.sh")
check "ignored_re found in run-inner.sh" present "$([ -n "$ire" ] && echo present || echo absent)"
[ -z "$ire" ] || {
    fires() { printf '%s' "$1" | grep -Eq "$ire"; echo $?; }   # 0 = matches (fires)
    check "fail-closed fires on an unknown rule id"      0 "$(fires 'Unrecognised active scan rule ID for job activeScan : 90028')"
    check "fail-closed fires on a non-functional field" 0 "$(fires 'the field requestWaitTime is deprecated and non-functional.')"
    check "fail-closed fires on a missing script engine" 0 "$(fires 'Job script Script Engine: ECMAScript : Bogus.js not found')"
    check "fail-closed ignores an added-script line"    1 "$(fires 'Job: script Start action: add')"
    check "fail-closed ignores a progress line"         1 "$(fires 'Job activeScan set threadPerHost = 1')"
}

# per-host contexts: N in-scope hosts -> N contexts (ctx-<host>) -> N context-scoped activeScan
# jobs, each budgeted at the total / N, with NO url-subtree (a url-scoped scan from the host root
# misses most endpoints). Reuses the sed-rewritten $T/run-inner.sh with a 2-host job (180 -> 90/host).
cat > "$T/job/job.conf" << 'EOF'
MODE=active
AUTH=1
AUTH0_DOMAIN=example.auth0.com
AUTH0_CLIENT_ID=cid
AUTH0_REALM=testrealm
SCAN_USERNAME=scan@example.com
BALANCE_URL=https://app-stg.example.com/billing/balance
SPIDER_BUDGET=4
ACTIVESCAN_MAXDURATION=180
PASSIVE_MAXDURATION=1
EOF
printf 'https://app-stg.example.com/\nhttps://web-stg.example.com/\n' > "$T/job/hosts.txt"
printf 'https://app-stg.example.com/health\nhttps://web-stg.example.com/health\n' > "$T/job/seeds.txt"
: > "$T/job/openapi.map"
plan2=$(SCAN_UA='security-scans (test)' ZAP_DRYRUN=1 sh "$T/run-inner.sh" 2> /dev/null)
hc() { printf '%s\n' "$plan2" | grep -q "$1" && echo present || echo absent; }
check "one context per host (2)"                 2 "$(printf '%s\n' "$plan2" | grep -c '^    - name: ctx-')"
check "one active scan job per host (2 hosts)"   2 "$(printf '%s\n' "$plan2" | grep -c '^  - type: activeScan$')"
check "per-host budget = total/nhosts (180/2=90)" 2 "$(printf '%s\n' "$plan2" | grep -c 'maxScanDurationInMins: 90$')"
check "no whole-scan 180-min active budget"      absent  "$(hc 'maxScanDurationInMins: 180$')"
check "each active scan binds a per-host context (2)" 2 "$(printf '%s\n' "$plan2" | awk '/^  - type: activeScan$/{f=1} /^  - type: passiveScan-wait$/{f=0} f&&/^      context: ctx-/{c++} END{print c+0}')"
check "active scans context-scoped, not url (0 url)"  0 "$(printf '%s\n' "$plan2" | awk '/^  - type: activeScan$/{f=1} /^  - type: passiveScan-wait$/{f=0} f&&/^      url:/{u++} END{print u+0}')"

# ctx_label uses the first DNS label, so two hosts sharing it (api-stg on two domains) must fail
# closed, not silently merge into one context.
printf 'https://api-stg.example.com/\nhttps://api-stg.example.org/\n' > "$T/job/hosts.txt"
printf 'https://api-stg.example.com/health\n' > "$T/job/seeds.txt"
: > "$T/job/openapi.map"
SCAN_UA='security-scans (test)' ZAP_DRYRUN=1 sh "$T/run-inner.sh" > /dev/null 2>&1
check "duplicate context label fails closed (exit 1)" 1 "$?"

# worst-case budget guard: spider + active + passive + overhead must fit RUN_LIMIT_MINUTES, or run-inner
# dies before ZAP starts (a `timeout` kill otherwise leaves no gates and no report). An adequate limit
# reaches the normal dry-run (exit 3).
cat > "$T/job/job.conf" << 'EOF'
MODE=active
AUTH=1
AUTH0_DOMAIN=example.auth0.com
AUTH0_CLIENT_ID=cid
AUTH0_REALM=testrealm
SCAN_USERNAME=scan@example.com
BALANCE_URL=https://app-stg.example.com/billing/balance
SPIDER_BUDGET=60
ACTIVESCAN_MAXDURATION=180
PASSIVE_MAXDURATION=20
RUN_LIMIT_MINUTES=200
EOF
printf 'https://app-stg.example.com/\n' > "$T/job/hosts.txt"
printf 'https://app-stg.example.com/health\n' > "$T/job/seeds.txt"
: > "$T/job/openapi.map"
SCAN_UA='security-scans (test)' ZAP_DRYRUN=1 sh "$T/run-inner.sh" > /dev/null 2>&1
check "worst-case budget over RUN_LIMIT_MINUTES fails closed (exit 1)" 1 "$?"   # 60+180+20+15=275 > 200
sed -e 's/^SPIDER_BUDGET=60/SPIDER_BUDGET=15/' -e 's/^RUN_LIMIT_MINUTES=200/RUN_LIMIT_MINUTES=240/' \
    "$T/job/job.conf" > "$T/job/job.conf.ok" && mv "$T/job/job.conf.ok" "$T/job/job.conf"
SCAN_UA='security-scans (test)' ZAP_DRYRUN=1 sh "$T/run-inner.sh" > /dev/null 2>&1
check "worst-case budget within RUN_LIMIT_MINUTES reaches the dry-run (exit 3)" 3 "$?"   # 15+180+20+15=230 <= 240

# 429-exempt host (GATE_429_EXEMPT_HOSTS, gate 6a) must be a host in hosts.txt: exempting an unscanned
# host is a silent config error, refused at job start (fail-closed, like the budget guard).
cat > "$T/job/job.conf" << 'EOF'
MODE=active
AUTH=1
AUTH0_DOMAIN=example.auth0.com
AUTH0_CLIENT_ID=cid
AUTH0_REALM=testrealm
SCAN_USERNAME=scan@example.com
BALANCE_URL=https://app-stg.example.com/billing/balance
SPIDER_BUDGET=4
ACTIVESCAN_MAXDURATION=1
PASSIVE_MAXDURATION=1
GATE_429_EXEMPT_HOSTS=api-stg.example.com
EOF
printf 'https://app-stg.example.com/\n' > "$T/job/hosts.txt"   # api-stg deliberately absent
printf 'https://app-stg.example.com/health\n' > "$T/job/seeds.txt"
: > "$T/job/openapi.map"
SCAN_UA='security-scans (test)' ZAP_DRYRUN=1 sh "$T/run-inner.sh" > /dev/null 2>&1
check "429-exempt host not in hosts.txt fails closed (exit 1)" 1 "$?"

# the same exemption with the host present proceeds to the dry-run (exit 3)
printf 'https://app-stg.example.com/\nhttps://api-stg.example.com/\n' > "$T/job/hosts.txt"
printf 'https://app-stg.example.com/health\nhttps://api-stg.example.com/health\n' > "$T/job/seeds.txt"
SCAN_UA='security-scans (test)' ZAP_DRYRUN=1 sh "$T/run-inner.sh" > /dev/null 2>&1
check "429-exempt host in hosts.txt proceeds (exit 3)" 3 "$?"

# An authenticated job without BALANCE_URL skips the balance gate and still reaches the dry-run.
cat > "$T/job/job.conf" << 'EOF'
MODE=active
AUTH=1
AUTH0_DOMAIN=example.auth0.com
AUTH0_CLIENT_ID=cid
AUTH0_REALM=testrealm
SCAN_USERNAME=scan@example.com
SPIDER_BUDGET=4
ACTIVESCAN_MAXDURATION=1
PASSIVE_MAXDURATION=1
EOF
printf 'https://app-stg.example.com/\n' > "$T/job/hosts.txt"
printf 'https://app-stg.example.com/health\n' > "$T/job/seeds.txt"
SCAN_UA='security-scans (test)' ZAP_DRYRUN=1 sh "$T/run-inner.sh" > /dev/null 2>&1
check "no BALANCE_URL: the balance gate is optional (exit 3)" 3 "$?"
sed -i '/^AUTH0_REALM=/d' "$T/job/job.conf"
SCAN_UA='security-scans (test)' ZAP_DRYRUN=1 sh "$T/run-inner.sh" > /dev/null 2>&1
check "an authenticated job without AUTH0_REALM fails closed (exit 1)" 1 "$?"

# The repo's own jobs: each config generates a plan, and the spec filter does its job.
rm -rf "$T/job" "$T/fspecs" && cp -r "$root/jobs/zap-staging" "$T/job"
cp "$root/scope/exclusions.txt" "$T/scope/exclusions.txt"
plan3=$(SCAN_UA='security-scans (zap-staging)' ZAP_DRYRUN=1 sh "$T/run-inner.sh" 2> /dev/null)
check "jobs/zap-staging generates a plan (exit 3)" 3 "$?"
check "...one active scan per host" "$(grep -vcE '^[[:space:]]*(#|$)' "$root/jobs/zap-staging/hosts.txt")" \
    "$(printf '%s\n' "$plan3" | grep -c '^  - type: activeScan$')"
fs=$T/fspecs/api.json
check "spec filter: an excluded path is dropped, even for GET" absent \
    "$(jq -e '.paths | has("/admin/users")' "$fs" > /dev/null && echo present || echo absent)"
check "spec filter: only GET operations remain" '["get"]' \
    "$(jq -c '[.paths[] | keys[] | select(. != "parameters")] | unique' "$fs")"
check "spec filter: a write-only path is gone" absent \
    "$(jq -e '.paths | has("/v1/billing/checkout")' "$fs" > /dev/null && echo present || echo absent)"
check "spec filter: internal trust headers are stripped, other parameters kept" '["limit"]' \
    "$(jq -c '[.paths["/v1/projects"].get.parameters[].name]' "$fs")"
rm -rf "$T/job" && cp -r "$root/jobs/zap-prod" "$T/job"
plan4=$(SCAN_UA='security-scans (zap-prod)' ZAP_DRYRUN=1 sh "$T/run-inner.sh" 2> /dev/null)
check "jobs/zap-prod generates a plan (exit 3)" 3 "$?"
check "...with no active scan, no OpenAPI import and no bearer" "0 0 0" \
    "$(printf '%s\n' "$plan4" | grep -c 'type: activeScan') $(printf '%s\n' "$plan4" | grep -c 'type: openapi') $(printf '%s\n' "$plan4" | grep -c 'Bearer')"
check "...and the deny-writes script still on" present "$(printf '%s\n' "$plan4" | grep -q 'name: deny-writes' && echo present || echo absent)"

echo "zap-plan: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
