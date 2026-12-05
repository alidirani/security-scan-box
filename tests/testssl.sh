#!/bin/sh
# Regression tests for jobs/testssl.sh. They run on Linux as any user, without the box or Docker: a
# copy of the job with its reports path moved into a temporary folder, and a mocked docker that serves
# canned testssl JSON. Run: sh tests/testssl.sh
set -u

here=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
export T
mkdir -p "$T/bin" "$T/jobs/testssl" "$T/reports/attack-surface/2026-11-01" "$T/fix"
sed -e "s#/srv/security-scans/reports#$T/reports#" "$here/../jobs/testssl.sh" > "$T/jobs/testssl.sh"
printf '# our zone\nexample.com\n' > "$T/jobs/testssl/zones.txt"

cat > "$T/bin/docker" << 'EOF'
#!/bin/sh
# Mock: "run" logs its arguments to $T/docker.log, one line per call. A testssl run gets
# $T/fix/<host>.json at its --jsonfile path under the -v mount (no fixture: an unreachable host); the
# cert check prints $T/fix/<host>.cert. Other commands do nothing.
[ "$1" = run ] || exit 0
printf '%s\n' "$*" | tr '\n' ' ' >> "$T/docker.log"
echo >> "$T/docker.log"
out= json= cert= p= pp=
for a do
    case $p in -v) out=${a%:/out} ;; --jsonfile) json=$a ;; esac
    [ "$a" != --entrypoint ] || cert=1
    pp=$p p=$a
done
if [ -n "$cert" ]; then # ... sh <host> <port>
    [ ! -f "$T/fix/$pp.cert" ] || cat "$T/fix/$pp.cert"
    exit 0
fi
f=$T/fix/${p%:*}.json
[ -f "$f" ] || f=$T/fix/unreachable.json
cp "$f" "$out/${json#/out/}"
EOF
chmod 755 "$T/bin/docker"
PATH=$T/bin:$PATH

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
has() { grep -qxF -- "$2" "$1" && echo yes || echo no; } # has <file> <line>
fixture() { # fixture <host> <id|severity|finding>...: testssl's flat JSON, ending in scanTime INFO
    h=$1
    shift
    case "$*" in *scanTime*) ;; *) set -- "$@" 'scanTime|INFO|42' ;; esac
    {
        echo '['
        for e do
            id=${e%%|*} r=${e#*|}
            printf '  {\n    "id"       : "%s",\n    "ip"       : "%s/192.0.2.7",\n' "$id" "$h"
            printf '    "severity" : "%s",\n    "finding"  : "%s"\n  },\n' "${r%%|*}" "${r#*|}"
        done
        echo ']'
    } > "$T/fix/$h.json"
}
run() { # run <job> <hosts file content>: one run; sets $out and $rc
    out=$(mktemp -d "$T/out.XXXXXX")
    printf '%s\n' "$2" > "$T/jobs/testssl/hosts"
    : > "$T/docker.log"
    rc=0
    env JOB="$1" OUT="$out" JOB_DIR="$T/jobs/testssl" ENV_FILE=/dev/null \
        SCAN_UA="security-scans ($1)" sh "$T/jobs/testssl.sh" > "$out/run.log" 2>&1 || rc=$?
}

soon=$(date -u -d '+10 days' '+%Y-%m-%d %H:%M')
later=$(date -u -d '+80 days' '+%Y-%m-%d %H:%M')
fixture unreachable 'scanProblem|FATAL|Can'"'"'t connect to 192.0.2.7:443'
fixture app-stg.example.com 'TLS1|LOW|offered (deprecated)' 'TLS1_2|OK|offered' 'TLS1_3|OK|offered with final' \
    'SSLv3|OK|not offered' 'cipherlist_3DES_IDEA|OK|not offered' 'cipherlist_OBSOLETED|LOW|offered' \
    "cert_notAfter <hostCert#1>|OK|$later" 'cert_chain_of_trust <hostCert#1>|OK|passed.' \
    'HSTS_time|OK|365 days (=31536000 seconds) > 15552000 seconds' \
    'BREACH|MEDIUM|potentially VULNERABLE, gzip HTTP compression detected' 'overall_grade|MEDIUM|B' \
    'HTTP_status_code|INFO|200 OK (\"/\")'
fixture api-stg.example.com 'TLS1_2|OK|offered' "cert_notAfter|HIGH|$soon" 'HSTS|LOW|not offered' \
    'SWEET32|HIGH|VULNERABLE, uses 64 bit block ciphers' 'overall_grade|OK|A+'
fixture cut-stg.example.com 'TLS1_2|OK|offered' 'scanTime|WARN|Scan interrupted'
fixture app.example.com 'TLS1_2|OK|offered' 'HSTS_time|LOW|0. HSTS is disabled'
printf 'verify: 0 (ok)\nissuer=C=US, O=Google Trust Services, CN=WE1\nnotAfter=Jan 24 13:47:00 2099 GMT\n' \
    > "$T/fix/docs.example.com.cert"
printf '%s\n' app.example.com:443 new.example.com:443 '--openssl=/tmp/x.example.com:443' evil.example.net:443 \
    -p.example.com:443 app.example.com:99999 1.2.3.4:443 APP.example.com:443 x.example.com:0443 \
    'x.example.com:443 extra' > "$T/reports/attack-surface/2026-11-01/https-hosts.txt"
printf '%s\n' "2026-11-01T03:00:01Z attack-surface ok 12m $T/reports/attack-surface/2026-11-01" \
    "2026-11-01T03:30:00Z attack-surface failed 3 5m $T/reports/attack-surface/2026-11-01.2" \
    "2026-11-01T03:40:00Z attack-surface-nonprod ok 3m $T/reports/attack-surface-nonprod/2026-11-01" \
    > "$T/reports/runs.log"
hosts='app-stg.example.com:443 full
api-stg.example.com:443 full # a comment
cut-stg.example.com:443 full
app.example.com:443 full
down.example.com:443 passive
docs.example.com:443 cert'

run testssl "$hosts"
check "a run with findings exits 0" 0 "$rc"
check "attack-surface: one new name kept, eight lines dropped" \
    "# attack-surface: 2026-11-01, 1 extra names, 8 lines dropped, 0 over the cap" "$(sed -n 3p "$out/findings.txt")"
check "...and it gets the cert profile" yes "$(has "$out/targets.txt" 'new.example.com:443 cert')"
check "...and no dropped value reaches docker" 0 "$(grep -c -e openssl= -e evil -e '-p\.coin' -e 99999 "$T/docker.log")"
check "every container runs without capabilities" "$(grep -c '' "$T/docker.log")" \
    "$(grep -c -- '--cap-drop ALL --security-opt no-new-privileges' "$T/docker.log")"
check "an escaped quote stays in the fact" yes "$(has "$out/summary.txt" 'app-stg.example.com:443 http note 200 OK ("/")')"
check "a full -stg name runs without --ids-friendly" 0 "$(grep app-stg "$T/docker.log" | grep -c ids-friendly)"
check "full on a prod name runs as passive" yes "$(has "$out/targets.txt" 'app.example.com:443 passive')"
check "...with --ids-friendly" 1 "$(grep ' app\.example' "$T/docker.log" | grep -c ids-friendly)"
check "TLS 1.0 offered is a finding" yes \
    "$(has "$out/summary.txt" 'app-stg.example.com:443 protocols finding offered: TLS1 TLS1_2 TLS1_3')"
check "grade B is a finding" yes "$(has "$out/findings.txt" 'app-stg.example.com:443 grade finding B')"
check "BREACH is a note" yes \
    "$(has "$out/summary.txt" 'app-stg.example.com:443 vuln note BREACH potentially VULNERABLE, gzip HTTP compression detected')"
check "...so no vulnerability finding" yes "$(has "$out/summary.txt" 'app-stg.example.com:443 vuln ok none at MEDIUM or worse')"
check "CBC is a note" yes "$(has "$out/summary.txt" 'app-stg.example.com:443 ciphers note CBC offered')"
check "a cert ending in 10 days is a finding" yes "$(has "$out/findings.txt" "api-stg.example.com:443 expiry finding $soon cert")"
check "...one in 80 days isn't" yes "$(has "$out/summary.txt" "app-stg.example.com:443 expiry ok $later cert <hostCert#1>")"
check "no HSTS is a finding" yes "$(has "$out/findings.txt" 'api-stg.example.com:443 hsts finding not offered')"
check "HSTS max-age=0 is a finding" yes "$(has "$out/findings.txt" 'app.example.com:443 hsts finding 0. HSTS is disabled')"
check "a HIGH vulnerability is a finding" yes \
    "$(has "$out/findings.txt" 'api-stg.example.com:443 vuln finding SWEET32 VULNERABLE, uses 64 bit block ciphers')"
check "a cut-off scan is incomplete" yes "$(has "$out/findings.txt" 'cut-stg.example.com:443 status incomplete scan cut off')"
check "an unreachable host is reported without its IP" yes \
    "$(has "$out/findings.txt" "down.example.com:443 status unreachable Can't connect to <ip>:443")"
check "the cert check reads expiry, issuer and chain" "yes yes" \
    "$(has "$out/summary.txt" 'docs.example.com:443 expiry ok 2099-01-24 13:47 cert (Google Trust Services)') $(has "$out/summary.txt" 'docs.example.com:443 chain ok 0 (ok)')"
check "no handshake is unreachable" yes "$(has "$out/findings.txt" 'new.example.com:443 status unreachable no TLS handshake')"
check "the first run is a baseline" '# baseline: no previous ok run' "$(sed -n 1p "$out/changes.txt")"
check "the counts" '# hosts: 7 tested, 4 reached' "$(sed -n 2p "$out/findings.txt")"

# A second run, with api-stg's HSTS fixed, against the first one as published.
mkdir -p "$T/reports/testssl"
mv "$out" "$T/reports/testssl/2026-11-01"
echo "2026-11-01T06:00:00Z testssl ok 40m $T/reports/testssl/2026-11-01" >> "$T/reports/runs.log"
fixture api-stg.example.com 'TLS1_2|OK|offered' "cert_notAfter|HIGH|$soon" \
    'HSTS_time|OK|730 days (=63072000 seconds) > 15552000 seconds' 'SWEET32|HIGH|VULNERABLE, uses 64 bit block ciphers' \
    'overall_grade|OK|A+'
run testssl "$hosts"
check "changes.txt holds exactly the change" \
    "- api-stg.example.com:443 hsts finding not offered|+ api-stg.example.com:443 hsts ok 730 days (=63072000 seconds) > 15552000 seconds" \
    "$(paste -sd '|' "$out/changes.txt")"

# A trial: -stg names only, and no attack-surface names.
run trial-testssl "$hosts"
check "a trial tests -stg names only" 0 "$(grep -c -v -e '-stg\.example\.com:443 full' "$out/targets.txt")"
check "...and reaches no other host" 0 "$(grep -c -v -e '-stg\.example\.com' "$T/docker.log")"
check "...and says it didn't use attack-surface" '# attack-surface: not used by trial-testssl' \
    "$(sed -n 3p "$out/findings.txt")"

# A forged attack-surface path is refused.
echo "2026-11-01T04:00:00Z attack-surface ok 1m /tmp/evil" >> "$T/reports/runs.log"
run testssl "$hosts"
check "a malformed run folder is refused" '# attack-surface: none (no ok run)' "$(sed -n 3p "$out/findings.txt")"
mkdir -p "$T/reports/attack-surface/2026-11-02"
echo "2026-11-02T03:00:00Z attack-surface ok 9m $T/reports/attack-surface/2026-11-02" >> "$T/reports/runs.log"
run testssl "$hosts"
check "an ok run without https-hosts.txt says so" '# attack-surface: 2026-11-02 has no https-hosts.txt' \
    "$(sed -n 3p "$out/findings.txt")"

run testssl 'down.example.com:443 passive'
check "no host reached is exit 3" 3 "$rc"
run testssl 'app.example.com:443'
check "a line without a profile is exit 2" 2 "$rc"
run testssl 'app.example.net:443 passive'
check "a name outside our zone is exit 2" 2 "$rc"
run testssl 'app.example.com:443 fast'
check "an unknown profile is exit 2" 2 "$rc"

run testssl 'app.staging.example.com:443 full'
check "a .staging. name is a staging name: it keeps the full profile" yes \
    "$(has "$out/targets.txt" 'app.staging.example.com:443 full')"
run testssl 'app.stgx.example.com:443 full'
check "...a name that only looks like one runs as passive" yes "$(has "$out/targets.txt" 'app.stgx.example.com:443 passive')"
printf 'example.com\nbad_zone.example\n' > "$T/jobs/testssl/zones.txt"
run testssl 'app.example.com:443 passive'
check "a zones.txt line that isn't a DNS name is exit 2" 2 "$rc"
: > "$T/jobs/testssl/zones.txt"
run testssl 'app.example.com:443 passive'
check "an empty zones.txt is exit 2" 2 "$rc"
printf 'example.com\n' > "$T/jobs/testssl/zones.txt"

echo "testssl: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
