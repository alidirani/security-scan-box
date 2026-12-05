#!/bin/sh
# Weekly TLS check: testssl.sh against the HTTPS endpoints in jobs/<name>/hosts, plus the names the
# latest attack-surface run found. One host at a time, no secrets. Profiles, outputs and what counts
# as a finding: jobs/testssl/README.md. Job format: CONTRACT.md.
set -eu

# testssl.sh 3.2.4: ghcr.io/testssl/testssl.sh:3.2, built 2026-10-27 from branch head c204449. Its CA
# stores no longer trust the eMudhra CAs whose keys leaked in October 2026.
image=ghcr.io/testssl/testssl.sh@sha256:07eef6f0a35ac86fddc28b5e81efbb6f1c009535d63cdfac43e8b20711e62df5
reports=/srv/security-scans/reports
max_extra=200                                     # attack-surface names beyond our list, at most
warn=$(date -u -d '+21 days' '+%Y-%m-%d %H:%M')   # a certificate ending before this is a finding

# Our zones (jobs/<name>/zones.txt) as one regex: dots escaped, joined with |. A zone that isn't a
# plain DNS name stops the run.
zones=$(awk '!/^[ \t]*(#|$)/ { print $1 }' "$JOB_DIR/zones.txt" 2> /dev/null) || zones=
[ -n "$zones" ] || { echo "no zones in $JOB_DIR/zones.txt" >&2 && exit 2; }
if printf '%s\n' "$zones" | grep -Evqx '[a-z0-9]([a-z0-9.-]*[a-z0-9])?'; then
    echo "zones.txt: a zone isn't a DNS name" >&2 && exit 2
fi
zone_re=$(printf '%s\n' "$zones" | sed 's/\./\\./g' | paste -sd '|' -)

# valid <host:port>: a name in one of our zones (no label starts with "-"), and a port from 1 to 65535.
valid() {
    printf '%s\n' "$1" | grep -Eqx "([a-z0-9]([a-z0-9-]*[a-z0-9])?\\.)*($zone_re):[1-9][0-9]{0,4}" &&
        [ "${1##*:}" -le 65535 ]
}

# staging_name <host:port>: a staging name by our naming convention: a label that is, or ends in,
# stg or staging (app-stg.example.com, app.staging.example.com). Change it to match yours.
staging_name() {
    printf '%s\n' "${1%:*}" | grep -Eq '(^|[.-])(stg|staging)\.'
}

# last_ok <job>: the folder of that job's latest ok run, only if its path has the published form
# (CONTRACT rule 8). What's in it is untrusted text.
last_ok() {
    f=$(awk -v j="$1" '$2 == j && $3 == "ok" { f = $NF } END { print f }' "$reports/runs.log" 2> /dev/null) || f=
    printf '%s\n' "$f" | grep -Eqx "$reports/$1/[0-9]{4}-[0-9]{2}-[0-9]{2}(\.[0-9]+)?" || return 1
    [ -d "$f" ] && [ ! -L "$f" ] || return 1
    printf '%s\n' "$f"
}

# Remove this job's containers, e.g. after a host hit its 15-minute cap.
cleanup() {
    ids=$(docker ps -q --filter "label=security-scans.job=$JOB") || ids=
    [ -z "$ids" ] || docker rm -f $ids > /dev/null || true
}

# The targets: our list (a bad line stops the run), then attack-surface's extra names as `cert`.
# `full` only ever applies to staging names, and a trial tests staging names only.
targets=$OUT/targets.txt
: > "$targets"
seen=' '
n=0
set -f
while IFS= read -r line || [ -n "$line" ]; do
    n=$((n + 1))
    set -- ${line%%#*}
    [ $# -gt 0 ] || continue
    if [ $# -ne 2 ] || ! valid "$1"; then
        echo "hosts line $n: expected <host>:<port> <profile>" >&2
        exit 2
    fi
    case $2 in full | passive | cert) ;; *) echo "hosts line $n: unknown profile" >&2 && exit 2 ;; esac
    stg=
    ! staging_name "$1" || stg=1
    case $JOB in trial-*) [ -n "$stg" ] || continue ;; esac
    case $seen in *" $1 "*) continue ;; esac
    seen="$seen$1 "
    profile=$2
    [ "$profile" != full ] || [ -n "$stg" ] || profile=passive
    printf '%s %s\n' "$1" "$profile" >> "$targets"
done < "$JOB_DIR/hosts"
set +f

if [ "$JOB" != testssl ]; then
    as_note="attack-surface: not used by $JOB"
elif ! as=$(last_ok attack-surface); then
    as_note='attack-surface: none (no ok run)'
elif [ ! -f "$as/https-hosts.txt" ] || [ -L "$as/https-hosts.txt" ]; then
    as_note="attack-surface: ${as##*/} has no https-hosts.txt"
else
    kept=0 dropped=0 over=0
    while IFS= read -r line || [ -n "$line" ]; do
        if ! valid "$line"; then
            dropped=$((dropped + 1))
            continue
        fi
        case $seen in *" $line "*) continue ;; esac
        if [ "$kept" -ge "$max_extra" ]; then
            over=$((over + 1))
            continue
        fi
        seen="$seen$line "
        printf '%s cert\n' "$line" >> "$targets"
        kept=$((kept + 1))
    done < "$as/https-hosts.txt"
    as_note="attack-surface: ${as##*/}, $kept extra names, $dropped lines dropped, $over over the cap"
fi
[ -s "$targets" ] || { echo "nothing to test" >&2 && exit 2; }

# A full or passive host: testssl's default run, into json/<host>_<port>.json. Passive adds
# --ids-friendly, which leaves out Heartbleed, CCS, Ticketbleed and ROBOT.
tls_check() {
    set -- --quiet --color 0 --warnings batch --ip one --connect-timeout 10 --openssl-timeout 10 \
        --user-agent "$SCAN_UA" --jsonfile "/out/json/$file.json"
    [ "$profile" = full ] || set -- "$@" --ids-friendly
    rc=0
    timeout -k 30s 15m docker run --rm --label "security-scans.job=$JOB" --cap-drop ALL \
        --security-opt no-new-privileges -v "$OUT:/out" "$image" "$@" "$target" < /dev/null > /dev/null || rc=$?
    [ "$rc" -ne 124 ] && [ "$rc" -ne 137 ] || cleanup
    [ -s "$OUT/json/$file.json" ] || { echo "$target status error no testssl output" && return; }
    awk -v t="$target" -v warn="$warn" -v profile="$profile" '
        function out(s) { print t " " s }
        function val(v) { # the value of a "key" : "value" line, with \" unescaped
            v = $0
            sub(/^[^:]*:[ \t]*"/, "", v)
            sub(/"[ \t]*,?[ \t]*$/, "", v)
            gsub(/\\"/, "\"", v)
            return v
        }
        /^[ \t]*"id"/       { id = val(); next }
        /^[ \t]*"severity"/ { sev = val(); next }
        /^[ \t]*"finding"/  { fin = val() } # the last key of each finding
        !/^[ \t]*"finding"/ { next }
        { label = index(id, " ") ? substr(id, index(id, " ") + 1) : "" }
        id == "scanProblem" && sev == "FATAL" { problem = fin; next }
        id == "scanTime" { done = (sev == "INFO"); next }
        id ~ /^(intermediate_)?cert_notAfter/ {
            kind = id ~ /^intermediate/ ? "intermediate" : "cert"
            out("expiry " (fin < warn ? "finding" : "ok") " " fin " " kind (label != "" ? " " label : ""))
            next
        }
        id ~ /^cert_chain_of_trust/ {
            out("chain " (fin ~ /^passed/ ? "ok" : "finding") " " fin (label != "" ? " " label : ""))
            next
        }
        id ~ /^cert_trust/ && id !~ /_wildcard/ {
            out("name " (sev ~ /^(MEDIUM|HIGH|CRITICAL)$/ ? "finding" : "ok") " " fin)
            next
        }
        id ~ /^(SSLv2|SSLv3|TLS1|TLS1_1|TLS1_2|TLS1_3)$/ {
            if (fin ~ /^offered/) {
                offered = offered " " id
                if (id ~ /^(SSLv2|SSLv3|TLS1|TLS1_1)$/) old = 1
            }
            next
        }
        id ~ /^cipherlist_(NULL|aNULL|EXPORT|LOW|3DES_IDEA)$/ {
            if (fin ~ /^offered/) weak = weak " " substr(id, 12)
            next
        }
        id == "cipherlist_OBSOLETED" && fin ~ /^offered/ { out("ciphers note CBC offered"); next }
        id == "cipherlist_STRONG_NOFS" && fin ~ /^offered/ { out("ciphers note RSA key exchange offered"); next }
        id == "HSTS" && fin == "not offered" { hsts = 1; out("hsts finding not offered"); next }
        id == "HSTS_time" { hsts = 1; out("hsts " (sev == "OK" ? "ok" : "finding") " " fin); next } # max-age=0 is LOW
        id ~ /^(heartbleed|CCS|ticketbleed|ROBOT|(in)?secure_(client_)?renego|CRIME_TLS|BREACH|SWEET32|POODLE_SSL|POODLE_TLS|fallback_SCSV|FREAK|LOGJAM|DROWN|BEAST|LUCKY13|winshock|RC4)/ {
            if (sev !~ /^(MEDIUM|HIGH|CRITICAL)$/) next
            if (id == "BREACH") { out("vuln note BREACH " fin); next }
            vulns++
            out("vuln finding " id " " fin)
            next
        }
        id == "overall_grade" {
            graded = 1
            out("grade " (fin == "A+" || fin == "A" ? "ok" : "finding") " " fin)
            next
        }
        id == "HTTP_status_code" { out("http note " fin); next }
        END {
            if (problem != "") {
                gsub(/[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/, "<ip>", problem)
                out("status unreachable " problem)
                exit
            }
            if (!done) { out("status incomplete scan cut off"); exit }
            out("status ok " profile)
            out("protocols " (old ? "finding" : "ok") " offered:" (offered != "" ? offered : " none"))
            out("ciphers " (weak != "" ? "finding" : "ok") " weak:" (weak != "" ? weak : " none"))
            if (!vulns) out("vuln ok none at MEDIUM or worse")
            if (!hsts) out("hsts unknown no HTTP response")
            if (profile == "full" && !graded) out("grade unknown none")
        }' "$OUT/json/$file.json"
}

# A cert host: one normal TLS handshake (openssl s_client), keeping only the verify result, the issuer
# and the end date. The session's own keys stay inside the container.
cert_check() {
    rc=0
    timeout -k 10s 2m docker run --rm --label "security-scans.job=$JOB" --cap-drop ALL \
        --security-opt no-new-privileges --entrypoint sh "$image" -c '
        o=$(timeout 30 openssl s_client -connect "$1:$2" -servername "$1" -verify_hostname "$1" \
            -CAfile /home/testssl/etc/Mozilla.pem < /dev/null 2> /dev/null) || :
        printf "%s\n" "$o" | sed -n "s/^ *Verify return code: /verify: /p" | head -n 1
        printf "%s\n" "$o" | openssl x509 -noout -issuer -enddate 2> /dev/null || :
    ' sh "$host" "$port" < /dev/null > "$OUT/cert/$file.txt" || rc=$?
    [ "$rc" -ne 124 ] && [ "$rc" -ne 137 ] || cleanup
    verify=$(sed -n 's/^verify: //p' "$OUT/cert/$file.txt")
    end=$(sed -n 's/^notAfter=//p' "$OUT/cert/$file.txt")
    if [ -z "$verify" ] || [ -z "$end" ]; then
        echo "$target status unreachable no TLS handshake"
        return
    fi
    issuer=$(sed -n 's/^issuer=//p' "$OUT/cert/$file.txt" | tr ',' '\n' | sed -n 's/^ *O *= *//p' | head -n 1)
    if end=$(date -u -d "$end" '+%Y-%m-%d %H:%M'); then
        result=$(awk -v e="$end" -v w="$warn" 'BEGIN { print (e < w ? "finding" : "ok") }')
    else
        end='unreadable date' result=finding
    fi
    echo "$target status ok cert"
    echo "$target expiry $result $end cert (${issuer:-unknown issuer})"
    case $verify in "0 "*) result=ok ;; *) result=finding ;; esac
    echo "$target chain $result $verify"
}

mkdir -p "$OUT/json" "$OUT/cert"
chmod 0777 "$OUT/json" # testssl writes as its own user
facts=$OUT/facts.txt
: > "$facts"
tested=0
while read -r target profile; do
    host=${target%:*}
    port=${target##*:}
    file=${host}_$port
    tested=$((tested + 1))
    echo "$(date -u +%H:%M:%S) $target $profile"
    case $profile in
    cert) cert_check >> "$facts" ;;
    *) tls_check >> "$facts" ;;
    esac
done < "$targets"

LC_ALL=C sort -u "$facts" > "$OUT/summary.txt"
rm -f "$facts"
reached=$(awk '$2 == "status" && $3 == "ok" { n++ } END { print n + 0 }' "$OUT/summary.txt")
{
    echo "# $(date -u +%F) $JOB, testssl 3.2.4, image ${image##*@}"
    echo "# hosts: $tested tested, $reached reached"
    echo "# $as_note"
    awk '$3 == "finding" || ($2 == "status" && $3 != "ok")' "$OUT/summary.txt"
} > "$OUT/findings.txt"

# changes.txt: this run against the previous ok run of the same job.
if prev=$(last_ok "$JOB") && [ -f "$prev/summary.txt" ] && [ ! -L "$prev/summary.txt" ]; then
    {
        LC_ALL=C sort -u "$prev/summary.txt" | LC_ALL=C comm -23 - "$OUT/summary.txt" | sed 's/^/- /'
        LC_ALL=C sort -u "$prev/summary.txt" | LC_ALL=C comm -13 - "$OUT/summary.txt" | sed 's/^/+ /'
    } > "$OUT/changes.txt"
else
    {
        echo '# baseline: no previous ok run'
        sed 's/^/+ /' "$OUT/summary.txt"
    } > "$OUT/changes.txt"
fi

echo "$tested tested, $reached reached"
[ "$reached" -gt 0 ] || { echo "no host could be tested" >&2 && exit 3; }
