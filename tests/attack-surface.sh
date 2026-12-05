#!/bin/sh
# Regression tests for the attack-surface job: its helpers (jobs/attack-surface/lib.sh) and its
# input files. They run offline on Linux as any user, without the box or Docker:
#   sh tests/attack-surface.sh
# The helpers decide which addresses get probed, so the scope checks come first.
set -u

here=$(cd "$(dirname "$0")" && pwd)
J=$here/../jobs/attack-surface
. "$J/lib.sh"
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
        printf 'FAIL  %s\n  expected: %s\n  got:      %s\n' "$1" "$2" "$3"
    fi
}
lines() { tr '\n' ';' | sed 's/;$//'; } # one line per check message
tab=$(printf '\t')

# --- Scope: which anchor addresses are targets --------------------------------------------------
self=192.0.2.250
cat > "$T/owned.txt" << 'EOF'
# label kind value env pin
alb/prod   name prod-alb.example     prod    dns
alb/stg    name stg-alb.example      staging dns
rds/stg    name stg-db.example       staging dns
alb/gone   name gone-alb.example     prod    dns
alb/cf     name cf.example           prod    dns
alb/priv   name priv.example         prod    dns
alb/self   name self.example         prod    dns
ec2/vpn    ip   52.30.0.1        prod    tls:vpn.example.com
ec2/badpin ip   52.30.0.2        prod    tls:vpn.example.com
vm/retained   ip   95.0.0.1       prod    retained-ip
ec2/excl   ip   52.40.0.1        prod    exclude
ec2/weak   ip   52.40.0.2        prod    none
ec2/cfip   ip   104.18.0.10        prod    retained-ip
EOF
{
    printf 'prod-alb.example\tNOERROR\t52.10.0.1,52.10.0.2\t\t\n'
    printf 'stg-alb.example\tNOERROR\t52.20.0.1\t\t\n'
    printf 'stg-db.example\tNOERROR\t52.20.0.2\t\t\n'
    printf 'gone-alb.example\tNXDOMAIN\t\t\t\n'
    printf 'cf.example\tNOERROR\t104.18.0.10\t\t\n'
    printf 'priv.example\tNOERROR\t10.0.1.22\t\t\n'
    printf 'self.example\tNOERROR\t192.0.2.250\t\t\n'
} > "$T/anchor-dns.tsv"
printf 'ec2/vpn ok\nec2/badpin fail\n' > "$T/pins.txt"

as_anchors "$T/owned.txt" full "$T/anchor-dns.tsv" "$T/pins.txt" "$self" > "$T/anchors.full"
check "full: a DNS anchor's addresses are targets" "alb/prod resolves 52.10.0.1;alb/prod resolves 52.10.0.2" \
    "$(grep '^alb/prod ' "$T/anchors.full" | lines)"
check "full: an NXDOMAIN anchor is gone" "alb/gone gone -" "$(grep '^alb/gone ' "$T/anchors.full")"
check "full: an anchor that resolves to Cloudflare is a mismatch" "alb/cf mismatch -" "$(grep '^alb/cf ' "$T/anchors.full")"
check "full: an anchor that resolves to a private address is a mismatch" "alb/priv mismatch -" "$(grep '^alb/priv ' "$T/anchors.full")"
check "full: an anchor that resolves to the box itself is a mismatch" "alb/self mismatch -" "$(grep '^alb/self ' "$T/anchors.full")"
check "full: a tls: pin that passed makes a target" "ec2/vpn resolves 52.30.0.1" "$(grep '^ec2/vpn ' "$T/anchors.full")"
check "full: a tls: pin that failed is a mismatch" "ec2/badpin mismatch -" "$(grep '^ec2/badpin ' "$T/anchors.full")"
check "full: a retained-ip anchor is a target" "vm/retained resolves 95.0.0.1" "$(grep '^vm/retained ' "$T/anchors.full")"
check "full: an excluded anchor is never a target" "ec2/excl exclude 52.40.0.1" "$(grep '^ec2/excl ' "$T/anchors.full")"
check "full: an unknown pin is a mismatch" "ec2/weak mismatch -" "$(grep '^ec2/weak ' "$T/anchors.full")"
check "full: a retained-ip on a Cloudflare address is a mismatch" "ec2/cfip mismatch -" "$(grep '^ec2/cfip ' "$T/anchors.full")"

as_anchors "$T/owned.txt" nonprod "$T/anchor-dns.tsv" /dev/null "$self" > "$T/anchors.np"
check "nonprod: only staging anchors are targets" "alb/stg;rds/stg" \
    "$(awk '$2 == "resolves" { print $1 }' "$T/anchors.np" | sort -u | lines)"
check "nonprod: prod anchors are out of scope, with no pin check" "alb/prod out-of-scope 52.10.0.1;alb/prod out-of-scope 52.10.0.2;ec2/vpn out-of-scope 52.30.0.1" \
    "$(grep -E '^(alb/prod|ec2/vpn) ' "$T/anchors.np" | lines)"

awk '$2 == "resolves" { print $3, $1 }' "$T/anchors.full" > "$T/targets.ok"
as_check_targets "$T/anchors.full" "$T/targets.ok" "$self" 2> /dev/null
check "targets taken from resolving anchors pass the check" 0 $?
for bad in "104.18.0.10 alb/cf" "52.40.0.1 ec2/excl" "52.10.0.1 alb/stg" "8.8.8.8 alb/prod" "10.0.1.22 alb/priv" \
    "192.0.2.250 alb/self" "52.10.0.1"; do
    { cat "$T/targets.ok"; echo "$bad"; } > "$T/targets.bad"
    as_check_targets "$T/anchors.full" "$T/targets.bad" "$self" 2> /dev/null
    check "a target that isn't a resolving anchor's address is refused: $bad" 1 $?
done

# --- The real owned.txt: every anchor carries a pin, and nothing weaker passes ------------------
check "owned.txt: every name anchor is pinned by dns, every ip anchor by tls:, retained-ip or exclude" "" \
    "$(awk '!/^[ \t]*(#|$)/ && !(($2 == "name" && $5 == "dns") || ($2 == "ip" && ($5 ~ /^tls:[a-z0-9.-]+$/ || $5 == "retained-ip" || $5 == "exclude"))) { print $1 }' "$J/owned.txt" | lines)"
as_anchors "$J/owned.txt" full /dev/null /dev/null "$self" > "$T/owned.offline"
check "the example owned.txt probes nothing until it's edited (no DNS, no pins)" "" \
    "$(awk '$2 == "resolves" { print $1 }' "$T/owned.offline" | lines)"
printf 'vm/vpn ok\n' > "$T/pins.example"
as_anchors "$J/owned.txt" full /dev/null "$T/pins.example" "$self" > "$T/owned.pinned"
check "...not even when its tls: pin passes: a documentation address is never a target" "vm/vpn mismatch -" \
    "$(grep '^vm/vpn ' "$T/owned.pinned")"
check "owned.txt: an exclude anchor is never probed" "vm/legacy-vpn exclude 203.0.113.20" \
    "$(grep '^vm/legacy-vpn ' "$T/owned.offline")"
check "the job probes prod only under its exact name" "1" \
    "$(grep -c '^case \$JOB in attack-surface) mode=full ;; \*) mode=nonprod ;; esac$' "$here/../jobs/attack-surface.sh")"

# --- Earlier runs (CONTRACT rule 8) -------------------------------------------------------------
R=$T/reports
mkdir -p "$R/attack-surface/2026-11-01" "$R/attack-surface/2026-11-08.2" "$R/other/2026-11-09"
cat > "$R/runs.log" << EOF
2026-11-01T03:00:01Z attack-surface ok 21m $R/attack-surface/2026-11-01
2026-11-08T03:00:01Z attack-surface ok 22m $R/attack-surface/2026-11-08.2
2026-11-09T03:00:01Z other ok 1m $R/other/2026-11-09
2026-11-15T03:00:01Z attack-surface failed 3 4m $R/attack-surface/2026-11-15
2026-11-15T04:00:01Z attack-surface refused egress 0m -
2026-11-15T05:00:01Z trial-attack-surface ok 9m $R/trial-attack-surface/2026-11-15
EOF
check "the last ok run of the same job is used, .n folders included" "$R/attack-surface/2026-11-08.2" \
    "$(as_prev_ok "$R/runs.log" attack-surface "$R")"
echo "2026-11-22T03:00:01Z attack-surface failed secret-in-report 3m $R/attack-surface/2026-11-22" >> "$R/runs.log"
check "a quarantined run is never used" "$R/attack-surface/2026-11-08.2" "$(as_prev_ok "$R/runs.log" attack-surface "$R")"
echo "2026-11-29T03:00:01Z attack-surface ok 2m $R/other/2026-11-09" >> "$R/runs.log"
check "an ok line pointing outside the job's folder is ignored" "" "$(as_prev_ok "$R/runs.log" attack-surface "$R")"
echo "2026-12-06T03:00:01Z attack-surface ok 2m $R/attack-surface/2026-12-06" >> "$R/runs.log"
check "an ok run whose folder is gone means a baseline" "" "$(as_prev_ok "$R/runs.log" attack-surface "$R")"
echo "2026-12-13T03:00:01Z attack-surface ok 2m $R/attack-surface/2026-11-01/../2026-11-08.2" >> "$R/runs.log"
check "a path with .. is ignored" "" "$(as_prev_ok "$R/runs.log" attack-surface "$R")"
check "no runs.log means a baseline" "" "$(as_prev_ok "$T/none.log" attack-surface "$R")"
mkdir -p "$T/elsewhere"
ln -s "$T/elsewhere" "$R/attack-surface/2026-12-20"
echo "2026-12-20T03:00:01Z attack-surface ok 2m $R/attack-surface/2026-12-20" >> "$R/runs.log"
check "a symlinked run folder is ignored" "" "$(as_prev_ok "$R/runs.log" attack-surface "$R")"

# --- Names ---------------------------------------------------------------------------------------
{
    printf 'app.example.com\tNOERROR\t104.18.0.10,172.64.0.10\t2606:4700::1\t\n'
    printf 'api.example.com\tNOERROR\t52.10.0.1,52.10.0.2\t\tprod-alb.example\n'
    printf 'www.example.com\tNOERROR\t45.60.0.10\t\tcdn.webflow.com\n'
    printf 'saas.example.com\tNOERROR\t104.16.1.1\t\tcustomers.vendor.example\n'
    printf 'db.example.com\tNOERROR\t52.40.0.1\t\t\n'
    printf 'old.example.com\tNOERROR\t\t\tdeleted.herokuapp.com\n'
    printf 'gone.example.com\tNXDOMAIN\t\t\t\n'
    printf 'Bad Name\tNOERROR\t1.2.3.4\t\t\n'
    printf 'meta.example.com\tNOERROR\t169.254.169.254\t\tsome.vendor.example\n'
    printf 'internal.example.com\tNOERROR\t10.0.0.5,104.18.0.10\t\t\n'
    printf 'box.example.com\tNOERROR\t192.0.2.250\t\t\n'
} > "$T/dns.tsv"
as_names "$T/dns.tsv" "$T/anchors.full" "$self" > "$T/names.facts"
check "names are classed" "name api.example.com owned:alb/prod;name app.example.com proxied;name box.example.com reserved:192.0.2.250;name db.example.com excluded:ec2/excl;name gone.example.com nxdomain;name internal.example.com reserved:10.0.0.5;name meta.example.com reserved:169.254.169.254;name old.example.com dangling:deleted.herokuapp.com;name saas.example.com vendor:customers.vendor.example;name www.example.com vendor:cdn.webflow.com" \
    "$(sort "$T/names.facts" | lines)"
check "a name with a reserved or the box's own address never reaches the HTTP probe" "" \
    "$(awk '$3 == "proxied" || $3 ~ /^(owned|vendor):/ { print $2 }' "$T/names.facts" | grep -E '^(meta|internal|box)\.' | lines)"
check "names outside our zones are dropped" "www.example.com;example.com" \
    "$(printf 'www.example.com\nevilexample.com\nexample.com.evil.example\nexample.com\nWWW.example\n' | as_in_zones "$J/zones.txt" | lines)"

# --- Shared exclusion list (rule 6) -------------------------------------------------------------
printf '# comment\n\n^https?://docs\\.example\\.com/\n' > "$T/exclusions.txt"
check "a name whose root URL matches an exclusion is dropped" "app.example.com" \
    "$(printf 'docs.example.com\napp.example.com\n' | as_scope_filter "$T/exclusions.txt" "$T/re" | lines)"
printf '[unclosed\n' > "$T/broken.txt"
check "a pattern check that fails drops every name" "" \
    "$(printf 'app.example.com\n' | as_scope_filter "$T/broken.txt" "$T/re" 2> /dev/null | lines)"
printf 'app.example.com\n' | as_scope_filter "$T" "$T/re" > "$T/kept" 2> /dev/null
check "a list that can't be read fails the call and keeps nothing" "fails 0" "$([ $? -ne 0 ] && echo fails) $(wc -l < "$T/kept")"
printf '# comments only\n\n' > "$T/empty.txt"
check "a list of comments only excludes nothing" "app.example.com" \
    "$(printf 'app.example.com\n' | as_scope_filter "$T/empty.txt" "$T/re" | lines)"

# --- Report: changes, unexpected, https-hosts, services ------------------------------------------
printf 'anchor alb/prod resolves\nname app.example.com proxied\nport alb/prod 443/tcp\n' | LC_ALL=C sort > "$T/prev.txt"
printf 'anchor alb/prod resolves\nname app.example.com proxied\nport alb/prod 22/tcp\n' | LC_ALL=C sort > "$T/now.txt"
check "changes: + and - lines in fact order" "+ port alb/prod 22/tcp;- port alb/prod 443/tcp" "$(as_changes "$T/prev.txt" "$T/now.txt" | lines)"
check "changes: a baseline starts with its marker" "# baseline: no previous ok run;+ anchor alb/prod resolves" \
    "$(as_changes "" "$T/now.txt" | head -2 | lines)"
check "changes: no difference, no lines" "" "$(as_changes "$T/now.txt" "$T/now.txt" | lines)"

cat > "$T/accepted.txt" << 'EOF'
port alb/prod 443/tcp     # by design
name www.example.com     # marketing site (Webflow)
EOF
printf 'app.example.com prod\ngone-declared.example.com prod\nempty-declared.example.com prod\nfail-declared.example.com prod\n' > "$T/declared.txt"
cat > "$T/summary.txt" << 'EOF'
anchor alb/gone gone
anchor alb/prod resolves
anchor ec2/badpin mismatch
name app.example.com proxied
name empty-declared.example.com no-address
name fail-declared.example.com dns-servfail
name gone-declared.example.com nxdomain
name meta.example.com reserved:169.254.169.254
name new.example.com proxied
name old.example.com dangling:deleted.herokuapp.com
name was-here.example.com nxdomain
name www.example.com vendor:cdn.webflow.com
port alb/prod 22/tcp
port alb/prod 443/tcp
EOF
check "unexpected: unaccepted ports, bad anchors, undeclared, dangling and reserved names, declared names without an address" \
    "anchor alb/gone gone;anchor ec2/badpin mismatch;name empty-declared.example.com no-address;name fail-declared.example.com dns-servfail;name gone-declared.example.com nxdomain;name meta.example.com reserved:169.254.169.254;name new.example.com proxied;name old.example.com dangling:deleted.herokuapp.com;port alb/prod 22/tcp" \
    "$(as_unexpected "$T/summary.txt" "$T/accepted.txt" "$T/declared.txt" | lines)"

{
    printf 'app.example.com\t443\thttps\t200\tGoogle Trust Services\tcloudflare\tExample\n'
    printf 'app.example.com\t80\thttp\t301\t-\tcloudflare\t\n'
    printf 'www.example.com\t443\thttps\t200\tLet_s Encrypt\tWebflow\t\n'
    printf 'api.example.com\t443\thttps\t404\tAmazon\t\t\n'
    printf 'x.example\t443\thttps\t200\t-\t\t\n'
} > "$T/http.tsv"
printf 'name api.example.com owned:alb/prod\nname app.example.com proxied\nname www.example.com vendor:cdn.webflow.com\nname x.example proxied\n' > "$T/sum2.txt"
check "https-hosts: our zone, TLS completed, endpoint ours" "api.example.com:443;app.example.com:443" \
    "$(as_https_hosts "$T/http.tsv" "$T/sum2.txt" "$J/zones.txt" | lines)"

printf '# Nmap 7.97 scan\nHost: 52.30.0.1 ()\tStatus: Up\nHost: 52.30.0.1 ()\tPorts: 80/open/tcp//http//Traefik http proxy/, 443/open/tcp//ssl|http//Traefik/, 8080/filtered/tcp/////\tIgnored State: filtered (1005)\n' > "$T/a.gnmap"
check "services: open TCP ports from nmap's grepable output" "52.30.0.1${tab}80${tab}http${tab}Traefik http proxy;52.30.0.1${tab}443${tab}ssl|http${tab}Traefik" \
    "$(as_services "$T/a.gnmap" | lines)"

# --- The real input files -------------------------------------------------------------------------
check "declared.txt: every name is in our zones and has an env" "" \
    "$(awk '!/^[ \t]*(#|$)/' "$J/declared.txt" | awk '{ print $1 }' | as_in_zones "$J/zones.txt" | wc -l |
        awk -v n="$(awk '!/^[ \t]*(#|$)/ && NF == 2' "$J/declared.txt" | wc -l)" '$1 != n { print "mismatch" }')"
check "ports.txt: 1008 distinct TCP ports, all 1-65535" "1008 0" \
    "$(awk '!/^[ \t]*(#|$)/' "$J/ports.txt" | sort -u | awk '!/^[0-9]+$/ || $1 < 1 || $1 > 65535 { bad++ } END { print NR, bad + 0 }')"
check "accepted.txt: every line is a port key with a reason" "" \
    "$(awk '!/^[ \t]*(#|$)/ && !($1 == "port" && $3 ~ /^[0-9]+\/(tcp|udp)$/ && /#/) && !($1 == "name" && /#/) { print }' "$J/accepted.txt" | lines)"

# --- The job stops before any probe without the box's own address ----------------------------------
mkdir -p "$T/bin" "$T/out"
printf '#!/bin/sh\necho "$*" >> "%s/docker.log"\n' "$T" > "$T/bin/docker"
chmod 755 "$T/bin/docker"
PATH=$T/bin:$PATH JOB=attack-surface OUT=$T/out JOB_DIR=$J SCAN_IP='' SCAN_UA=test \
    sh "$here/../jobs/attack-surface.sh" > /dev/null 2>&1
check "no SCAN_IP: exit 2, and no container was started" "2 none" "$? $([ -e "$T/docker.log" ] && echo some || echo none)"

echo "attack-surface: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
