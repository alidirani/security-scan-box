#!/bin/sh
# lib/zap/run-inner.sh — the shared ZAP engine, run INSIDE the pinned container (PID 1, user 'zap')
# by lib/zap/launch.sh. One engine for every zap-* job; the per-job differences come from /job
# (job.conf, hosts.txt, seeds.txt, and for active jobs openapi.map + specs/).
#
# Mounts (from launch.sh): /out (writable run folder = $OUT on the host), /job (jobs/<name>/, ro),
# /scope (ro, exclusions.txt), /common (ro, this file). Secrets, if any, arrive as env vars from
# the job's --env-file. run-scan sets SCAN_UA.
#
# Security (CONTRACT rules 3 and 4):
#   - No secret on a command line (the host's `ps` can see container argv): the token request body
#     is built with jq from the environment and sent on curl's stdin; the bearer header too.
#   - Reports use the non-"-plus" templates, which carry no HTTP messages.
#   - The ID token lives in a shell variable, in /tmp/zap-plan.yaml, and in ZAP's own stdout (its
#     automation log echoes the replacer rule): all inside this --rm container, never under /out.
#     ZAP's stdout goes to /tmp and only a JWT-redacted copy reaches the log. The replacer rule that
#     adds the bearer matches our hosts only. The exported history (tokens in headers) stays in /tmp
#     and is deleted after the gates run.
#   - After the scan, this script greps all of /out for the ID token and the opaque access token
#     (which run-scan's patterns would miss) and writes SECRET-FOUND.txt on a hit.
#   - A TERM trap runs that grep (not the full gates) even when run-scan stops the job at its limit.
set -eu

OUT=/out
JOBD=/job
SCOPE_FILE=/scope/exclusions.txt
PLAN=/tmp/zap-plan.yaml       # generated; holds the bearer; never under /out
HAR=/tmp/zap-history.har      # exported history for the method + excluded-path gates; carries tokens
TALLY=/tmp/zap-reqtally       # "<host> <status>" per response, from the deny-writes script (gate 6a). The path is also in the script below: keep them in step.
EXRE=/tmp/zap-exre            # exclusion entries, one regex per line, for the excluded-path gate
SPECS_OUT=/tmp/specs          # filtered specs (from /job/specs); never under /out
NH=/tmp/zap-hosts.norm        # in-scope hosts, normalized to one trailing slash
ZAP_ID_TOKEN=''
ZAP_ACCESS_TOKEN=''
ZAP_PID=''
zaplog=''   # ZAP's own stdout, captured to /tmp and logged JWT-redacted (step 5)
af_fail=''  # set in step 5 if ZAP silently ignored a plan directive (fail-closed)

ts() { date -u +%H:%M:%SZ; }
log() { printf '%s run-inner: %s\n' "$(ts)" "$*"; }   # -> run.log (in /out); NEVER log a token
die() { log "FAIL: $*"; exit 1; }
# emit $1 (ZAP's stdout) with any JWT (the bearer ZAP echoes) redacted; silent if absent
redact_jwt() { [ -r "$1" ] || return 0; sed -E 's#eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+#<jwt-redacted>#g' "$1"; }

# Per-host context name from a host URL: https://api.staging.example.com/ -> ctx-api. Each in-scope
# host gets its own context, so its active scan covers "all URLs of the context" (everything the
# OpenAPI import and the spider found) with its own time budget. A scan scoped to the host's root
# URL instead misses most endpoints when the root itself returns 404.
ctx_label() {
    printf 'ctx-%s' "$(printf '%s' "$1" | sed -E 's#^[a-z][a-z0-9+.-]*://##; s#[:/].*##; s#\..*##; s#[^A-Za-z0-9_-]#-#g')"
}
# The context of the in-scope host a URL sits under. hosts.txt ends each host with '/', so the '/'
# after the host is the boundary and a look-alike (https://<host>.evil.example/) can't match.
# Returns non-zero if the URL matches no in-scope host (the caller fails closed).
host_ctx_for() {
    _u=$1
    while IFS= read -r _h; do
        case "$_h" in '' | '#'*) continue ;; esac
        _hb=${_h%/}
        case "$_u" in "$_hb"/* | "$_hb") ctx_label "$_h"; return 0 ;; esac
    done < "$NH"
    return 1
}

# --- token self-grep + sentinel (CONTRACT rule 4); also called from the TERM trap ---
grep_secrets() {
    rc=0
    for tok in "$ZAP_ID_TOKEN" "$ZAP_ACCESS_TOKEN"; do
        [ -n "$tok" ] || continue
        files=$(grep -rlF -- "$tok" "$OUT" 2>/dev/null) || files=''
        if [ -n "$files" ]; then
            rc=1
            {
                echo "run-inner found a runtime token in these files (value not shown):"
                printf '%s\n' "$files"
            } >> "$OUT/SECRET-FOUND.txt"
        fi
    done
    return $rc
}

on_term() {
    trap '' TERM INT        # don't re-enter
    log "stop requested; stopping ZAP"
    [ -z "$ZAP_PID" ] || kill -TERM "$ZAP_PID" 2>/dev/null || true
    i=0
    while [ "$i" -lt 25 ] && [ -n "$ZAP_PID" ] && kill -0 "$ZAP_PID" 2>/dev/null; do
        i=$((i + 1)); sleep 1
    done
    [ -z "$ZAP_PID" ] || kill -KILL "$ZAP_PID" 2>/dev/null || true
    redact_jwt "$zaplog" || true   # a timed-out run still logs ZAP's output (redacted)
    rm -f "$HAR" "$TALLY" "$zaplog" 2>/dev/null || true
    grep_secrets || log "secret-in-report: see SECRET-FOUND.txt"
    exit 143
}
trap on_term TERM INT

# --- 1. fail-closed exclusion list (CONTRACT rule 6) ---
[ -r "$SCOPE_FILE" ] || die "exclusion list $SCOPE_FILE missing or unreadable"
excludes=$(grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$SCOPE_FILE") || excludes=''
[ -n "$excludes" ] || die "exclusion list has no entries"
printf '%s\n' "$excludes" > "$EXRE"

# --- 2. per-job config (non-secret; CONTRACT rule 3) ---
[ -r "$JOBD/job.conf" ] || die "missing $JOBD/job.conf"
MODE=''; AUTH=0
AUTH0_DOMAIN=''; AUTH0_CLIENT_ID=''; AUTH0_AUDIENCE=''; AUTH0_REALM=''; SCAN_USERNAME=''
BALANCE_URL=''; BALANCE_JQ='.balance'
STRIP_HEADERS_RE='^X-Internal-'
SPIDER_BUDGET=20; SPIDER_MAXDEPTH=5; ACTIVESCAN_MAXDURATION=0; PASSIVE_MAXDURATION=10
# Gate 6a: bare hosts (space-separated) whose 429s are reported in request-counts.txt but do NOT
# fail the run: hosts whose 429s come from the app's own per-user limiter, not from the edge rate
# limit the scan must stay under. Empty = zero tolerance.
GATE_429_EXEMPT_HOSTS=''
# Rate cap: worst case ~= hostPerScan * threadPerHost * (1000 / delayInMs) requests per second.
# Hosts are active-scanned one at a time (one activeScan job each, step 4), and hostPerScan=1 is a
# global backstop. The gate fails on ONE 429, and delayInMs is a pace, not a hard cap, so keep
# headroom under your edge's per-IP limit. The spider is serialized (threadCount 1).
ACTIVESCAN_THREADS=1; ACTIVESCAN_DELAY_MS=300; SPIDER_THREADS=1; ACTIVESCAN_HOSTPERSCAN=1
# shellcheck disable=SC1091
. "$JOBD/job.conf"
# hostPerScan feeds a -config argument, not a plan parameter ZAP would range-check, so check it here.
case "$ACTIVESCAN_HOSTPERSCAN" in '' | *[!0-9]*) die "job.conf: ACTIVESCAN_HOSTPERSCAN must be a positive integer" ;; esac
[ "$ACTIVESCAN_HOSTPERSCAN" -ge 1 ] || die "job.conf: ACTIVESCAN_HOSTPERSCAN must be >= 1"
ZAP_SCANNER_CFG="scanner.hostPerScan=$ACTIVESCAN_HOSTPERSCAN"
[ "$MODE" = active ] || [ "$MODE" = passive ] || die "job.conf: MODE must be 'active' or 'passive'"
[ "$MODE" != active ] || [ "$AUTH" = 1 ] || die "job.conf: an active job needs AUTH=1"
# Worst-case wall clock: the plan's jobs run one after another (spiders, then the per-host active
# scans, then the passive-scan wait, then export and reports), so the budgets add up. If that sum
# plus overhead can't finish before run-scan's `timeout` kills the container, the run would die
# mid-scan with no gates and no report. Refuse up front instead. RUN_LIMIT_MINUTES must equal the
# cron <limit> (tests/cron.sh checks it); unset skips the check (an ad-hoc run).
if [ -n "${RUN_LIMIT_MINUTES:-}" ]; then
    case "$RUN_LIMIT_MINUTES" in '' | *[!0-9]*) die "job.conf: RUN_LIMIT_MINUTES must be whole minutes" ;; esac
    budget_headroom=15   # ZAP boot + OpenAPI import + history export + two reports + safety
    worst=$((SPIDER_BUDGET + ACTIVESCAN_MAXDURATION + PASSIVE_MAXDURATION + budget_headroom))
    [ "$worst" -le "$RUN_LIMIT_MINUTES" ] || die "job.conf: worst-case budget ${worst}m (spider $SPIDER_BUDGET + active $ACTIVESCAN_MAXDURATION + passive $PASSIVE_MAXDURATION + ${budget_headroom}m overhead) exceeds the ${RUN_LIMIT_MINUTES}m kill-switch; lower the budgets or raise RUN_LIMIT_MINUTES and the cron <limit>"
fi
[ -r "$JOBD/hosts.txt" ] || die "missing $JOBD/hosts.txt"
[ -r "$JOBD/seeds.txt" ] || die "missing $JOBD/seeds.txt"
# Normalize the in-scope hosts to exactly one trailing slash, so the '/' after the host is always
# the scope and bearer boundary. An empty list is fatal: no job may run unscoped.
grep -vE '^[[:space:]]*(#|$)' "$JOBD/hosts.txt" | sed 's#/*$#/#' > "$NH"
[ -s "$NH" ] || die "hosts.txt has no entries"
nhosts=$(grep -c . "$NH")
# In-scope bare hosts (no scheme or port): the allow-list of the deny-writes script (step 4) and of
# the off-scope gate (6a). A request to any other host is blocked before it leaves ZAP (a redirect
# off our hosts included); a RESPONSE from another host (the block failed) fails the run.
ALLOWED_HOSTS=$(sed -E 's#^[a-z][a-z0-9+.-]*://##; s#[:/].*##' "$NH" | paste -sd ' ' -)
[ -n "$ALLOWED_HOSTS" ] || die "no in-scope hosts for the host allow-list"
# ctx_label uses the first DNS label, so two hosts that share it would collide: fail closed.
dup=$(while IFS= read -r h; do case "$h" in '' | '#'*) continue ;; esac; ctx_label "$h"; echo; done < "$NH" | sort | uniq -d | head -1)
[ -z "$dup" ] || die "two hosts share context label '$dup' (ctx_label uses the first DNS label); give them distinct hosts.txt entries"

# Each 429-exempt host must be a host in hosts.txt: exempting a host that isn't scanned is a silent
# config error, so refuse it at job start.
# shellcheck disable=SC2086  # space-separated list: word-splitting is intended
for eh in $GATE_429_EXEMPT_HOSTS; do
    found_eh=''
    while IFS= read -r h; do
        case "$h" in '' | '#'*) continue ;; esac
        hb=$(printf '%s' "$h" | sed -E 's#^[a-z][a-z0-9+.-]*://##; s#[:/].*##')
        if [ "$hb" = "$eh" ]; then found_eh=1; break; fi
    done < "$NH"
    [ -n "$found_eh" ] || die "GATE_429_EXEMPT_HOSTS lists '$eh', which is not a host in hosts.txt"
done

# The spider budget is a total across all seeds (one spider job per seed): per seed = budget / seeds.
nseeds=$(grep -vcE '^[[:space:]]*(#|$)' "$JOBD/seeds.txt") || nseeds=0
[ "$nseeds" -ge 1 ] || die "seeds.txt has no entries"
perseed=$((SPIDER_BUDGET / nseeds))
[ "$perseed" -ge 1 ] || perseed=1

# Every seed and OpenAPI target must sit under an in-scope host: check up front, so the message
# reaches the log rather than a half-written plan.
while IFS= read -r s; do
    case "$s" in '' | '#'*) continue ;; esac
    host_ctx_for "$s" > /dev/null || die "seed '$s' matches no host in hosts.txt"
done < "$JOBD/seeds.txt"
if [ "$MODE" = active ] && [ -r "$JOBD/openapi.map" ]; then
    while IFS=' ' read -r spec target; do
        case "$spec" in '' | '#'*) continue ;; esac
        host_ctx_for "$target" > /dev/null || die "openapi target '$target' matches no host in hosts.txt"
    done < "$JOBD/openapi.map"
fi

# --- 3. auth (active): an Auth0 ID token for the scan user; secrets never on argv, never echoed ---
if [ "$AUTH" = 1 ]; then
    for v in AUTH0_DOMAIN AUTH0_CLIENT_ID AUTH0_REALM SCAN_USERNAME; do
        eval "val=\${$v:-}"
        [ -n "$val" ] || die "an authenticated job needs $v in job.conf"
    done
    if [ -n "${ZAP_DRYRUN:-}" ]; then
        ZAP_ID_TOKEN='DRYRUN-NOT-A-REAL-TOKEN'
        log "dry-run: skipping the token request and the balance check"
    else
        [ -n "${ZAP_SCAN_PASSWORD:-}" ] || die "no scan-user password (env file not mounted?)"
        log "requesting an ID token for the scan user"
        # Build the form body with jq FROM THE ENVIRONMENT (so no secret reaches curl's argv, which
        # the host's `ps` can read) and send it on stdin. The password-realm grant names the scan
        # user's own database connection, so no other connection is touched. The ID token is the
        # bearer, so no API audience is requested unless AUTH0_AUDIENCE is set. No offline_access:
        # no refresh token.
        export SCAN_USERNAME AUTH0_CLIENT_ID AUTH0_AUDIENCE AUTH0_REALM
        body=$(jq -rn '
            "grant_type=\("http://auth0.com/oauth/grant-type/password-realm" | @uri)"
            + "&username=\(env.SCAN_USERNAME // "" | @uri)"
            + "&password=\(env.ZAP_SCAN_PASSWORD // "" | @uri)"
            + "&client_id=\(env.AUTH0_CLIENT_ID // "" | @uri)"
            + "&realm=\(env.AUTH0_REALM // "" | @uri)"
            + (if (env.AUTH0_AUDIENCE // "") != "" then "&audience=\(env.AUTH0_AUDIENCE | @uri)" else "" end)
            + "&scope=\("openid profile email" | @uri)"
            + (if (env.ZAP_CLIENT_SECRET // "") != "" then "&client_secret=\(env.ZAP_CLIENT_SECRET | @uri)" else "" end)
        ') || die "could not build the token request body"
        resp=$(printf '%s' "$body" | curl -fsS --max-time 30 \
            -H 'Content-Type: application/x-www-form-urlencoded' --data-binary @- \
            "https://$AUTH0_DOMAIN/oauth/token") || die "token request failed"
        body=''
        ZAP_ID_TOKEN=$(printf '%s' "$resp" | jq -r '.id_token // empty')
        ZAP_ACCESS_TOKEN=$(printf '%s' "$resp" | jq -r '.access_token // empty')
        resp=''
        [ -n "$ZAP_ID_TOKEN" ] || die "no id_token in the token response"

        # Optional pre-scan balance gate: the scan user must hold nothing it could spend (credits,
        # a balance, a quota), so an active scan can't buy or start anything. The bearer goes on
        # stdin (-H @-), never on argv. BALANCE_JQ picks the number out of the response.
        if [ -n "$BALANCE_URL" ]; then
            log "pre-scan balance check"
            bal=$(printf 'Authorization: Bearer %s' "$ZAP_ID_TOKEN" \
                | curl -fsS --max-time 30 -H @- "$BALANCE_URL") || die "could not read the scan user's balance"
            balnum=$(printf '%s' "$bal" | jq -r "($BALANCE_JQ) // empty" 2>/dev/null) || balnum=''
            bal=''
            case "$balnum" in
                0 | 0.0 | 0.00) log "balance is 0" ;;
                '') die "could not parse the balance (BALANCE_JQ found nothing)" ;;
                *) die "scan user balance is $balnum, expected 0" ;;
            esac
        fi
    fi

    # Default-deny-writes spec filter: keep GET only, drop the excluded paths, strip internal trust
    # headers (STRIP_HEADERS_RE, case-insensitive). Filtered specs go to /tmp, never into /out.
    if [ -r "$JOBD/openapi.map" ]; then
        mkdir -p "$SPECS_OUT"
        exre_one=$(printf '%s' "$excludes" | paste -sd '|' -)
        while IFS=' ' read -r spec target; do
            case "$spec" in '' | '#'*) continue ;; esac
            [ -r "$JOBD/specs/$spec" ] || die "missing spec $JOBD/specs/$spec"
            jq --arg exre "$exre_one" --arg strip "$STRIP_HEADERS_RE" '
              .paths |= (
                to_entries
                | map(select((.key | test($exre)) | not))
                | map(.value |= (to_entries | map(select(.key == "get" or .key == "parameters")) | from_entries))
                | map(select(.value | has("get")))
                | from_entries
              )
              | walk(
                  if (type == "object") and ((.parameters? | type) == "array")
                  then .parameters |= map(select((.name // "") | test($strip; "i") | not))
                  else . end)
            ' "$JOBD/specs/$spec" > "$SPECS_OUT/$spec" || die "spec filter failed for $spec"
        done < "$JOBD/openapi.map"
    fi

    # The bearer is restricted to our hosts, so a redirect or out-of-scope fetch never carries it.
    hosts_re=$(sed 's/\./\\./g' "$NH" | paste -sd '|' -)
    [ -n "$hosts_re" ] || die "no in-scope hosts; refusing to build an unscoped bearer rule"
fi

# --- 4. generate the plan (/tmp; holds the bearer; never under /out) ---
umask 077
{
    echo '--- # generated by lib/zap/run-inner.sh; the bearer below dies with this --rm container'
    echo 'env:'
    echo '  contexts:'
    # One context per in-scope host. includePaths is explicit, anchored and dot-escaped, so a
    # look-alike such as https://<host>.evil.example/ is not in scope.
    while IFS= read -r h; do
        case "$h" in '' | '#'*) continue ;; esac
        printf '    - name: %s\n' "$(ctx_label "$h")"
        echo '      urls:'
        printf "        - '%s'\n" "$h"
        echo '      includePaths:'
        printf "        - '^%s.*'\n" "$(printf '%s' "$h" | sed 's/\./\\./g')"
        echo '      excludePaths:'
        printf '%s\n' "$excludes" | while IFS= read -r e; do
            printf "        - '.*%s.*'\n" "$e"
        done
    done < "$NH"
    echo '  parameters:'
    echo '    failOnError: false'
    echo '    continueOnFailure: true'
    echo '    progressToStdout: true'
    echo 'jobs:'
    # replacer: the bearer (scoped to our hosts), the scan's User-Agent, and no Upgrade header (so a
    # WAF rule that skips websockets on that header alone can't be tripped).
    echo '  - type: replacer'
    echo '    parameters:'
    echo '      deleteAllRules: true'
    echo '    rules:'
    if [ "$AUTH" = 1 ]; then
        echo '      - description: auth'
        echo '        matchType: req_header'
        echo '        matchString: Authorization'
        printf "        url: '^(%s).*'\n" "$hosts_re"
        printf "        replacementString: 'Bearer %s'\n" "$ZAP_ID_TOKEN"
    fi
    echo '      - description: ua'
    echo '        matchType: req_header'
    echo '        matchString: User-Agent'
    printf "        replacementString: '%s'\n" "$SCAN_UA"
    echo '      - description: strip-upgrade'
    echo '        matchType: req_header'
    echo '        matchString: Upgrade'
    echo "        replacementString: ''"
    echo '  - type: passiveScan-config'
    echo '    parameters:'
    echo '      scanOnlyInScope: true'
    # The deny-writes httpsender script runs for ALL of ZAP's traffic (spider, OpenAPI import, active
    # scan) in every mode, and enforces two rules before a request leaves ZAP:
    #   1. host allow-list: a request to a host that isn't in hosts.txt is rewritten to
    #      blocked.invalid, which fails at DNS so nothing leaves the box, with every header stripped
    #      so no bearer or cookie travels, and is recorded "<host> BLOCKED" in the tally;
    #   2. default-deny-writes: an in-scope request that isn't a read (GET/HEAD/OPTIONS) is
    #      rewritten to GET, so no scan rule can write, whatever its method.
    # Step 5 confirms the script loaded; the gates in step 6 are the detective backstops.
    allow_js=''
    # shellcheck disable=SC2086  # ALLOWED_HOSTS is a space-separated list: word-splitting is intended
    for _ah in $ALLOWED_HOSTS; do allow_js="$allow_js\"$_ah\":1,"; done
    echo '  - type: script'
    echo '    parameters:'
    echo '      action: add'
    echo '      type: httpsender'
    echo "      engine: 'ECMAScript : Graal.js'"
    echo '      name: deny-writes'
    echo '      inline: |'
    printf '        var ALLOWED = {%s};\n' "$allow_js"
    printf '        var SINK = "blocked.invalid";\n'
    cat <<'EOF'
        function tally(host, token) {
          try {
            var Files = Java.type("java.nio.file.Files");
            var Paths = Java.type("java.nio.file.Paths");
            var OO = Java.type("java.nio.file.StandardOpenOption");
            var JString = Java.type("java.lang.String");
            Files.write(Paths.get("/tmp/zap-reqtally"),
                        new JString(host + " " + token + "\n").getBytes(),
                        OO.CREATE, OO.APPEND);
          } catch (e) {}
        }
        function sendingRequest(msg, initiator, helper) {
          var h = msg.getRequestHeader();
          // lower-case and drop a trailing dot, so an upper-case or FQDN form of an in-scope host
          // isn't blocked by mistake; responseReceived normalizes the same way.
          var host = String(h.getURI().getHost()).toLowerCase().replace(/\.$/, "");
          if (!ALLOWED[host]) {
            // Off-scope host: record the attempt (the control working, not a failure), then replace
            // the request with a bare GET to the sink. Three rewrites, cleanest first; if all of them
            // throw, the request would leave for the third party, so record BLOCK-FAILED, which fails
            // the run in gate 6a even when no response comes back.
            tally(host, "BLOCKED");
            var done = false;
            try {
              var HRH = Java.type("org.parosproxy.paros.network.HttpRequestHeader");
              var URI = Java.type("org.apache.commons.httpclient.URI");
              msg.setRequestHeader(new HRH("GET", new URI("http://" + SINK + "/", true), "HTTP/1.1"));
              msg.setRequestBody("");
              done = true;
            } catch (e) {
              try {
                h.setMessage("GET http://" + SINK + "/ HTTP/1.1\r\n\r\n");
                msg.setRequestBody(""); h.setContentLength(0);
                done = true;
              } catch (e2) {
                try {
                  var URI2 = Java.type("org.apache.commons.httpclient.URI");
                  h.setURI(new URI2("http://" + SINK + "/", true));
                  h.setMethod("GET");
                  h.setHeader("Authorization", null);
                  h.setHeader("Cookie", null);
                  msg.setRequestBody(""); h.setContentLength(0);
                  done = true;
                } catch (e3) {}
              }
            }
            if (!done) tally(host, "BLOCK-FAILED");
            return;
          }
          var m = String(h.getMethod()).toUpperCase();
          if (m !== "GET" && m !== "HEAD" && m !== "OPTIONS") {
            h.setMethod("GET");
            msg.setRequestBody("");
            h.setContentLength(0);
          }
        }
        function responseReceived(msg, initiator, helper) {
          // Count every response, independent of the history export (which drops a time-capped
          // active scan's messages): "<host> <status>", counts only, so no token can leak. The sink
          // is skipped: a blocked attempt is already recorded. A failure here must never stop the
          // scan; gate 6a fails the run if the tally is missing or short.
          try {
            var host = String(msg.getRequestHeader().getURI().getHost()).toLowerCase().replace(/\.$/, "");
            if (host === SINK) return;
            tally(host, msg.getResponseHeader().getStatusCode());
          } catch (e) {}
        }
  - type: script
    parameters:
      action: enable
      name: deny-writes
EOF
    # OpenAPI imports (active only), each pointing at the FILTERED spec in /tmp
    if [ "$MODE" = active ] && [ -r "$JOBD/openapi.map" ]; then
        while IFS=' ' read -r spec target; do
            case "$spec" in '' | '#'*) continue ;; esac
            echo '  - type: openapi'
            echo '    parameters:'
            printf '      apiFile: %s/%s\n' "$SPECS_OUT" "$spec"
            printf "      targetUrl: '%s'\n" "$target"
            printf '      context: %s\n' "$(host_ctx_for "$target")"
        done < "$JOBD/openapi.map"
    fi
    # One spider per seed; postForm and processForm off, so it never submits a form
    while IFS= read -r s; do
        case "$s" in '' | '#'*) continue ;; esac
        echo '  - type: spider'
        echo '    parameters:'
        printf '      context: %s\n' "$(host_ctx_for "$s")"
        printf "      url: '%s'\n" "$s"
        printf '      maxDuration: %s\n' "$perseed"
        printf '      maxDepth: %s\n' "$SPIDER_MAXDEPTH"
        echo '      postForm: false'
        echo '      processForm: false'
        printf '      threadCount: %s\n' "$SPIDER_THREADS"
        printf "      userAgent: '%s'\n" "$SCAN_UA"
    done < "$JOBD/seeds.txt"
    # Active scan (active only): one job per in-scope host, each scanning its own context and capped
    # at the total budget / nhosts, so a slow first host can't starve the rest. The jobs run one
    # after another, which holds the per-IP rate. injectPluginIdInHeader tags every request with
    # X-ZAP-Scan-ID, so if a write ever slips past the deny-writes script, the method gate can name
    # the rule that sent it.
    if [ "$MODE" = active ]; then
        if [ "$ACTIVESCAN_MAXDURATION" -gt 0 ]; then
            perhost=$((ACTIVESCAN_MAXDURATION / nhosts)); [ "$perhost" -ge 1 ] || perhost=1
        else
            perhost=0   # 0 = unlimited
        fi
        while IFS= read -r h; do
            case "$h" in '' | '#'*) continue ;; esac
            echo '  - type: activeScan'
            echo '    parameters:'
            printf '      context: %s\n' "$(ctx_label "$h")"
            printf '      maxScanDurationInMins: %s\n' "$perhost"
            echo '      maxRuleDurationInMins: 10'
            printf '      threadPerHost: %s\n' "$ACTIVESCAN_THREADS"
            printf '      delayInMs: %s\n' "$ACTIVESCAN_DELAY_MS"
            echo '      injectPluginIdInHeader: true'
            echo '    policyDefinition:'
            echo '      defaultStrength: Medium'
            echo '      defaultThreshold: Medium'
        done < "$NH"
    fi
    echo '  - type: passiveScan-wait'
    echo '    parameters:'
    printf '      maxDuration: %s\n' "$PASSIVE_MAXDURATION"
    # Export all tool messages to /tmp for the method and excluded-path gates (it carries tokens:
    # never under /out, deleted after the gates).
    echo '  - type: export'
    echo '    parameters:'
    echo '      type: har'
    echo '      source: all'
    printf '      fileName: %s\n' "$HAR"
    # Reports: the non-"-plus" templates (no HTTP messages) -> /out
    echo '  - type: report'
    echo '    parameters:'
    echo '      template: traditional-json'
    echo '      reportDir: /out'
    echo '      reportFile: report'
    echo '  - type: report'
    echo '    parameters:'
    echo '      template: traditional-html'
    echo '      reportDir: /out'
    echo '      reportFile: report'
    # Findings are not errors: the run completes and reports whatever their severity.
    echo '  - type: exitStatus'
    echo '    parameters:'
    echo '      okExitValue: 0'
} > "$PLAN"
umask 022

if [ -n "${ZAP_DRYRUN:-}" ]; then
    log "dry-run: scanner config + generated plan follow (ZAP, gates and token grep skipped)"
    log "zap -config $ZAP_SCANNER_CFG"
    cat "$PLAN"
    rm -f "$PLAN"
    exit 3   # non-zero, so a stray ZAP_DRYRUN logs `failed 3`, never a silent `ok` with no report
fi

# --- 5. run ZAP in the background, so the TERM trap can stop it and still grep ---
log "starting ZAP ($MODE)"
zaplog=/tmp/zap-stdout
zap.sh -cmd -config "$ZAP_SCANNER_CFG" -autorun "$PLAN" -silent > "$zaplog" 2>&1 &
ZAP_PID=$!
zrc=0
wait "$ZAP_PID" || zrc=$?   # a non-zero ZAP exit (2 = warnings) must NOT skip the gates and the grep
ZAP_PID=''
# ZAP runs the plan with failOnError false, so an unknown rule id, a mistyped or non-functional
# parameter, or a script that failed to load is only a warning: the scan would carry on with the
# wrong config and still report ok. Read ZAP's output (JWT-redacted) and fail closed on those. An
# output that can't be read fails too: the run can't be verified.
if redact_jwt "$zaplog" > /tmp/zap-stdout.red 2>/dev/null && [ -s /tmp/zap-stdout.red ]; then
    cat /tmp/zap-stdout.red
else
    : > /tmp/zap-stdout.red
    log "could not capture/redact ZAP's output: cannot verify the plan ran as written (fail-closed)"
    af_fail=1
fi
rm -f "$zaplog" 2>/dev/null || true
log "ZAP exited $zrc"
rm -f "$PLAN" 2>/dev/null || true   # drop the bearer-bearing plan promptly

ignored_re='[Uu]nrecognised|[Uu]nexpected parameter|non-functional|Script Engine.* not found|[Ff]ailed to (add|enable|load|run)[^|]*script|ScriptException'
if grep -Eq "$ignored_re" /tmp/zap-stdout.red 2>/dev/null; then
    log "ZAP accepted-but-ignored a plan directive (fail-closed); offending line(s):"
    grep -E "$ignored_re" /tmp/zap-stdout.red | sort -u | head -10 | while IFS= read -r l; do log "  $l"; done
    af_fail=1
fi
# httpsender scripts start disabled: confirm the deny-writes script was added AND enabled.
if ! { grep -q 'script Start action: add' /tmp/zap-stdout.red && grep -q 'script Start action: enable' /tmp/zap-stdout.red; }; then
    log "deny-writes script add/enable not confirmed in ZAP's output (fail-closed)"
    af_fail=1
fi
rm -f /tmp/zap-stdout.red 2>/dev/null || true

# --- 6. post-scan gates: FAIL CLOSED. If the scan can't be verified, the run fails ---
gate_fail=''

# 6a. The request tally (complete, unlike the history export). The 429 gate is host-scoped: a 429
# from a host that isn't exempt means the scan outpaced the edge rate limit and fails the run;
# exempt hosts' 429s are reported in request-counts.txt only.
if [ ! -s "$TALLY" ]; then
    log "request tally missing/empty: cannot count the scan (fail-closed)"
    gate_fail=1
else
    awk -f /common/tally-counts.awk "$TALLY" | sort > "$OUT/request-counts.txt"
    treq=$(awk '$2 ~ /^[0-9]+$/ {n++} END {print n + 0}' "$TALLY")                    # real responses only
    tblk=$(awk '$2 == "BLOCKED" {n++} END {print n + 0}' "$TALLY")                    # off-scope requests blocked
    t429=$(awk '$2 == 429 {n++} END {print n + 0}' "$TALLY")                          # all hosts (reported)
    g429=$(awk -v exempt="$GATE_429_EXEMPT_HOSTS" -f /common/gate-429.awk "$TALLY")   # non-exempt (gated)
    log "responses counted (all hosts): $treq; off-scope blocked: $tblk; 429: $t429 (per host, with 403/5xx/blocked, in request-counts.txt)"
    if [ "$t429" -ne "$g429" ]; then
        log "429s: $t429 total, $((t429 - g429)) on exempt host(s) [$GATE_429_EXEMPT_HOSTS], $g429 gate-counted"
    fi
    [ "$g429" -eq 0 ] || { log "429 responses on non-exempt host(s): $g429 (the scan outpaced the edge rate limit)"; gate_fail=1; }
    # Off-scope detective: a RESPONSE from a host not in hosts.txt means the host block failed and a
    # third party answered. A "<host> BLOCKED" line is the block working and doesn't fail.
    offscope=$(awk -v allow="$ALLOWED_HOSTS" -f /common/offscope.awk "$TALLY")
    [ -z "$offscope" ] || { log "off-scope host response(s) -- the host block FAILED, a third party answered: $offscope"; gate_fail=1; }
    # BLOCK-FAILED: every rewrite of an off-scope request threw, so it may have left unmodified.
    if grep -q ' BLOCK-FAILED$' "$TALLY"; then
        bf=$(awk '$2 == "BLOCK-FAILED" { c[$1]++ } END { for (h in c) printf "%s(%d) ", h, c[h] }' "$TALLY")
        log "off-scope request rewrite FAILED -- the request may have reached a third party: $bf"
        gate_fail=1
    fi
fi
rm -f "$TALLY" 2>/dev/null || true

# 6b. Method and excluded-path gates, from the history export (a partial view once a scan hits its
# time cap; the deny-writes script is the guarantee, these are the detective backstop).
if [ ! -r "$HAR" ]; then
    log "no history export (ZAP may have crashed or rejected the plan): cannot verify the scan"
    gate_fail=1
else
    nent=$(jq -r '.log.entries | length' "$HAR" 2>/dev/null) || nent=''
    case "${nent:-}" in
        '' | *[!0-9]*) log "history export unreadable/unparseable: cannot verify the scan"; gate_fail=1; nent=0 ;;
    esac
    if [ -z "$gate_fail" ] && [ "$nent" -lt "$nseeds" ]; then
        log "history export has $nent entries (< $nseeds seeds): too few to verify the scan"
        gate_fail=1
    fi
    if [ "$nent" -gt 0 ]; then
        # Excluded-path gate: any request to an excluded path means the excludes didn't hold.
        # grep: 0 = match (fail), 1 = no match (ok), >= 2 = error (fail closed).
        jq -r '.log.entries[].request.url' "$HAR" 2>/dev/null > /tmp/zap-urls || : > /tmp/zap-urls
        set +e
        grep -E -f "$EXRE" /tmp/zap-urls > /tmp/zap-hits 2>/dev/null
        grc=$?
        set -e
        case "$grc" in
            0) log "excluded-path hit(s): $(sort -u /tmp/zap-hits | head -5 | tr '\n' ' ')"; gate_fail=1 ;;
            1) : ;;
            *) log "excluded-path gate: grep error ($grc)"; gate_fail=1 ;;
        esac
        # Method gate: only reads (GET/HEAD/OPTIONS) may appear, the same list the script enforces.
        # On a breach, log the count, the hosts and the X-ZAP-Scan-ID rule ids.
        set +e
        jq -r '[.log.entries[].request.method] | unique | .[]' "$HAR" 2>/dev/null \
            | grep -ivE '^(GET|HEAD|OPTIONS)$' > /tmp/zap-meth
        mrc=$?
        set -e
        case "$mrc" in
            0)
                wsel='.log.entries[]|select(.request.method|test("^(GET|HEAD|OPTIONS)$";"i")|not)'
                wcnt=$(jq -r "[$wsel]|length" "$HAR" 2>/dev/null) || wcnt='?'
                whosts=$(jq -r "$wsel|.request.url" "$HAR" 2>/dev/null \
                    | sed -E 's#^(https?://[^/]+).*#\1#' | sort -u | tr '\n' ' ')
                wrules=$(jq -r "$wsel|.request.headers[]|select(.name|ascii_downcase==\"x-zap-scan-id\")|.value" \
                    "$HAR" 2>/dev/null | sort -u | tr '\n' ' ')
                log "non-read method(s) sent (default-deny-writes breach): methods=[$(tr '\n' ' ' < /tmp/zap-meth)] count=$wcnt hosts=[$whosts] rule-ids=[${wrules:-none}]"
                gate_fail=1
                ;;
            1) : ;;
            *) log "method gate: error"; gate_fail=1 ;;
        esac
        # The tally must be a superset of the export: for every host the export shows with a real
        # response, request-counts.txt must show at least as many. The writer swallows its own
        # errors, so a part-way failure would show up here.
        if [ -s "$OUT/request-counts.txt" ]; then
            # Check jq's own exit, not a pipe's: a jq failure (e.g. out of memory on a big export)
            # would otherwise leave an empty host list and pass.
            if jq -r '.log.entries[] | select((.response.status // 0) > 0) | .request.url' "$HAR" > /tmp/zap-harurls 2>/dev/null; then
                sed -E 's#^[a-zA-Z][a-zA-Z0-9+.-]*://([^/:]+).*#\1#' /tmp/zap-harurls | sort | uniq -c > /tmp/zap-harhosts
                short=$(awk '
                    NR == FNR { for (i = 2; i <= NF; i++) if ($i ~ /^responses=/) { split($i, a, "="); t[$1] = a[2] } next }
                    { have = ($2 in t) ? t[$2] : 0; if (have < $1) printf "%s(tally=%d<export=%d) ", $2, have, $1 }
                ' "$OUT/request-counts.txt" /tmp/zap-harhosts)
                if [ -n "$short" ]; then
                    log "request tally below the history export -- the counter undercounted: $short"
                    gate_fail=1
                fi
            else
                log "could not parse the history export for the tally lower bound (fail-closed)"
                gate_fail=1
            fi
            rm -f /tmp/zap-harurls /tmp/zap-harhosts
        fi
        rm -f /tmp/zap-urls /tmp/zap-hits /tmp/zap-meth
    fi
    rm -f "$HAR"
fi

# Post-scan balance gate (authenticated, when configured): bearer on stdin, never argv.
if [ "$AUTH" = 1 ] && [ -n "$BALANCE_URL" ]; then
    bal=$(printf 'Authorization: Bearer %s' "$ZAP_ID_TOKEN" \
        | curl -fsS --max-time 30 -H @- "$BALANCE_URL") || bal=''
    balnum=$(printf '%s' "$bal" | jq -r "($BALANCE_JQ) // empty" 2>/dev/null) || balnum=''
    bal=''
    case "$balnum" in
        0 | 0.0 | 0.00) : ;;
        '') log "could not read the post-scan balance"; gate_fail=1 ;;
        *) log "post-scan balance is $balnum, expected 0"; gate_fail=1 ;;
    esac
fi

# --- 6c. value-free summaries for the results bucket: findings.txt and changes.txt. Written in
#     every mode and whatever the gates said, so a failed run still uploads what it has. Metadata
#     only (risk, confidence, plugin id, alert name, host, count): never a URL, parameter or
#     evidence. Written before the token grep below, so that grep covers them too. ---
# have_report is set only for a NON-EMPTY, valid JSON report: jq exits 0 on empty input without
# parsing anything, so `jq -e .` is the check. A missing or half-written report leaves the findings
# UNKNOWN, not zero.
have_report=''
if [ -s "$OUT/report.json" ] && jq -e . "$OUT/report.json" > /dev/null 2>&1 \
    && jq -r -f /common/findings.jq "$OUT/report.json" > /tmp/zap-findings.raw 2>/dev/null; then
    LC_ALL=C sort /tmp/zap-findings.raw > "$OUT/findings.txt"
    have_report=1
else
    : > "$OUT/findings.txt"
fi
rm -f /tmp/zap-findings.raw 2>/dev/null || true
# With no valid report, don't diff against the previous run (every earlier finding would look
# fixed), and fail the run, so it never becomes the next run's baseline.
if [ -z "$have_report" ]; then
    echo '# changes unavailable: no valid report.json this run' > "$OUT/changes.txt"
    log "no valid report.json: findings empty, changes unavailable; failing the run so it is not a baseline"
    gate_fail=1
elif [ -r /prev-findings.txt ]; then
    awk -f /common/changes.awk /prev-findings.txt "$OUT/findings.txt" 2>/dev/null | LC_ALL=C sort \
        > "$OUT/changes.txt" || : > "$OUT/changes.txt"
else
    { echo '# baseline: no previous ok run'; sed 's/^/+ /' "$OUT/findings.txt"; } > "$OUT/changes.txt" ||
        : > "$OUT/changes.txt"
fi
log "wrote findings.txt ($(grep -c . "$OUT/findings.txt" 2>/dev/null || echo 0) alerts) and changes.txt"

# --- 7. token self-grep of /out (both tokens); sentinel on a hit ---
if ! grep_secrets; then
    log "secret-in-report: a runtime token reached /out; see SECRET-FOUND.txt"
    exit 1
fi

[ -z "$gate_fail$af_fail" ] || die "post-scan gate(s) failed"
log "done; gates passed"
exit 0
