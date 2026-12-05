#!/bin/sh
# attack-surface: each week, list the public names in our zones and the open TCP ports and services
# on the addresses we own, and compare them with the last ok run. The format and rules are in
# CONTRACT.md; what each file means is in jobs/attack-surface/README.md.
#
# The port scan touches only owned.txt's addresses, after their checks. Only the job named exactly
# attack-surface probes prod: attack-surface-nonprod and trials probe the non-prod anchors and
# names only. There are no credentials, so the job has no env file.
set -eu

. "$JOB_DIR/lib.sh"

# Images, pinned by digest (rule 1). nmap comes from Alpine's package in the naabu image.
SUBFINDER=projectdiscovery/subfinder@sha256:2f5ddea311db2a8b848e40f1b669fc655d0eb78b74a74ead93d3850e372b12bf # v2.17.0
DNSX=projectdiscovery/dnsx@sha256:8fced0bedf3655e06c9f1805f6277d60d4988a4b13209e24b3d7cde7baa656ec           # v1.2.2
HTTPX=projectdiscovery/httpx@sha256:f8275a7c6aaec187249df9eaf4ad9196f4677adfc6a51a47b4aaa1d4db4f8ffc         # v1.12.0
NAABU=projectdiscovery/naabu@sha256:0b7efcd6eb4bf7be2c5cfb2bbfe091a132df0e442e549267bca818a4cef15ea4         # v2.6.1, nmap 7.97
CURL=curlimages/curl@sha256:58adaa4e8dca9c988bae2aba4ab3434a0bb2da16bbe3f92dec39ec7785166777               # 8.22.0
JQ=ghcr.io/jqlang/jq@sha256:4f34c6d23f4b1372ac789752cc955dc67c2ae177eb1b5860b75cdc5091ce6f91                # 1.8.1

case $JOB in attack-surface) mode=full ;; *) mode=nonprod ;; esac
reports=/srv/security-scans/reports
work=$OUT/work
mkdir -p "$work" "$OUT/nmap"
chmod 0777 "$work" "$OUT/nmap" # the containers run as nobody

# run [docker option]... <image> [arg]...: one container as nobody, without capabilities, with a
# read-only root, the run folder at /out and the inputs at /job. Tool output goes to files.
run() {
    docker run --rm --label "security-scans.job=$JOB" --user 65534:65534 --cap-drop ALL \
        --security-opt no-new-privileges --read-only --tmpfs /tmp -e HOME=/tmp \
        -v "$OUT:/out" -v "$JOB_DIR:/job:ro" "$@" < /dev/null > /dev/null
}
# jqf <program> <input>: one of the job's jq programs over a file in the run folder, no network.
jqf() {
    [ -e "$OUT/$2" ] || : > "$OUT/$2"
    docker run --rm --label "security-scans.job=$JOB" --network none --user 65534:65534 \
        --cap-drop ALL --security-opt no-new-privileges --read-only \
        -v "$OUT:/out:ro" -v "$JOB_DIR:/job:ro" "$JQ" -R -r -f "/job/$1" "/out/$2"
}
resolve() { # resolve <names file> <output>: A, AAAA and CNAME for each name (paths in the run folder)
    run "$DNSX" -l "/out/$1" -a -aaaa -cname -rc noerror,nxdomain,servfail,refused -j -or -silent \
        -duc -retry 3 -o "/out/$2"
}
uncommented() { awk '!/^[ \t]*(#|$)/' "$@"; }

# The box's own IPv4, from run-scan's egress check: it is never a target.
self=${SCAN_IP:-}
printf '%s\n' "$self" | grep -Eqx '[0-9]{1,3}(\.[0-9]{1,3}){3}' || { echo "SCAN_IP isn't an IPv4 address" >&2; exit 2; }
prev=$(as_prev_ok "$reports/runs.log" "$JOB" "$reports")
echo "mode $mode; previous ok run: ${prev:-none}"

# 1. Our addresses: name anchors through DNS, then each tls: pin's certificate check (full only).
uncommented "$JOB_DIR/owned.txt" | awk '$2 == "name" { print $3 }' > "$work/anchor-names.txt"
resolve work/anchor-names.txt work/anchor-dnsx.jsonl
jqf dns.jq work/anchor-dnsx.jsonl > "$work/anchor-dns.tsv"
: > "$work/pins.txt"
if [ "$mode" = full ]; then
    uncommented "$JOB_DIR/owned.txt" | awk '$2 == "ip" && $5 ~ /^tls:./ { print $1, $3, substr($5, 5) }' |
        while read -r label ip name; do
            case $ip$name in *[!a-z0-9.-]*) echo "$label fail" >> "$work/pins.txt"; continue ;; esac
            if run "$CURL" -sS -o /dev/null --max-time 15 -A "$SCAN_UA" --resolve "$name:443:$ip" \
                "https://$name/" 2>> "$work/pins.log"; then
                echo "$label ok" >> "$work/pins.txt"
            else
                echo "$label fail" >> "$work/pins.txt"
            fi
        done
fi
as_anchors "$JOB_DIR/owned.txt" "$mode" "$work/anchor-dns.tsv" "$work/pins.txt" "$self" > "$OUT/anchors.txt"

# 2. Names: subfinder (passive sources only), terraform's names and the last ok run's names, all
# through DNS. Nothing in this step contacts our hosts.
uncommented "$JOB_DIR/zones.txt" | awk '{ print $1 }' > "$work/zones.txt"
run "$SUBFINDER" -dL /out/work/zones.txt -silent -oJ -duc -timeout 30 -max-time 10 -o /out/subfinder.jsonl
{
    jqf names.jq subfinder.jsonl
    cat "$work/zones.txt" # the zones themselves: subfinder lists only their subdomains
    uncommented "$JOB_DIR/declared.txt" | awk '{ print $1 }'
    if [ -n "$prev" ] && [ -r "$prev/summary.txt" ]; then awk '$1 == "name" { print $2 }' "$prev/summary.txt"; fi
} | as_in_zones "$JOB_DIR/zones.txt" | LC_ALL=C sort -u > "$work/names.txt"
resolve work/names.txt dnsx.jsonl
jqf dns.jq dnsx.jsonl > "$work/dns.tsv"
as_names "$work/dns.tsv" "$OUT/anchors.txt" "$self" > "$work/names.facts"

# 3. HTTP: one GET / on 80 and 443 per name with an address, following no redirect. Excluded and
# reserved names, the shared exclusion list's (rule 6) and, in a non-prod run, every prod or
# undeclared name are left out. httpx also refuses reserved addresses and the box's own when it
# connects, in case a name resolves differently by then.
awk '$3 == "proxied" || $3 ~ /^(owned|vendor):/ { print $2 }' "$work/names.facts" > "$work/http-names.all"
if [ "$mode" = full ]; then
    cp "$work/http-names.all" "$work/http-names.txt"
else
    uncommented "$JOB_DIR/declared.txt" | awk '$2 != "prod" { print $1 }' > "$work/nonprod-names.txt"
    awk 'FILENAME == ARGV[1] { np[$1] = 1; next } $1 in np' "$work/nonprod-names.txt" "$work/http-names.all" \
        > "$work/http-names.txt"
fi
if [ -n "${SCOPE:-}" ]; then
    # run-scan sets SCOPE once the shared list exists; a list it can't read is a broken deploy.
    [ -r "$SCOPE/exclusions.txt" ] || { echo "SCOPE is set, but $SCOPE/exclusions.txt can't be read" >&2; exit 1; }
    as_scope_filter "$SCOPE/exclusions.txt" "$work/exclusions.re" < "$work/http-names.txt" > "$work/http-names.in-scope"
    mv "$work/http-names.in-scope" "$work/http-names.txt"
fi
if [ -s "$work/http-names.txt" ]; then
    never=private-ips,$(printf '%s' "$AS_RESERVED" | tr -s ' \n' ',,'),$self
    run "$HTTPX" -l /out/work/http-names.txt -p http:80,https:443 -sc -title -server -tls-grab -j -silent \
        -duc -random-agent=false -H "User-Agent: $SCAN_UA" -e "$never" -rl 5 -t 5 -timeout 10 -retries 1 \
        -o /out/httpx.jsonl
fi
jqf http.jq httpx.jsonl > "$work/http.tsv"

# 4. Ports: every target is checked against the anchors first. Then a TCP connect scan of ports.txt,
# and version detection on what's open, on one address per anchor.
awk '$2 == "resolves" { print $3, $1 }' "$OUT/anchors.txt" | LC_ALL=C sort -u > "$OUT/targets.txt"
as_check_targets "$OUT/anchors.txt" "$OUT/targets.txt" "$self"
awk '{ print $1 }' "$OUT/targets.txt" > "$work/target-ips.txt"
if [ -s "$work/target-ips.txt" ]; then
    ports=$(uncommented "$JOB_DIR/ports.txt" | paste -sd, -)
    # -timeout takes a duration: a bare number means seconds, not the milliseconds its help says.
    run "$NAABU" -list /out/work/target-ips.txt -p "$ports" -s c -Pn -iv 4 -rate 50 -c 50 -retries 1 \
        -timeout 1s -j -silent -duc -o /out/naabu.jsonl
fi
jqf ports.jq naabu.jsonl > "$work/open.tsv"
awk 'FILENAME == ARGV[1] { label[$1] = $2; next } ($1 in label) && !seen[label[$1] " " $2]++ { print label[$1], $1, $2 }' \
    "$OUT/targets.txt" "$work/open.tsv" |
    awk '!($1 in ip) { ip[$1] = $2 } { p[$1] = p[$1] (p[$1] == "" ? "" : ",") $3 } END { for (l in ip) print l, ip[l], p[l] }' \
        > "$work/nmap-plan.txt"
while read -r label ip open; do
    f=$(printf '%s' "$label" | tr -c 'a-z0-9.-' '_')
    run --entrypoint nmap "$NAABU" --unprivileged -sT -sV -Pn -n --max-retries 1 --host-timeout 15m \
        --script-args "http.useragent=$SCAN_UA" -p "$open" -oX "/out/nmap/$f.xml" -oG "/out/nmap/$f.gnmap" "$ip"
done < "$work/nmap-plan.txt"
set -- "$OUT"/nmap/*.gnmap
if [ -e "$1" ]; then as_services "$@" > "$work/services.tsv"; else : > "$work/services.tsv"; fi

# An address that left its anchor while the scan ran may not have been ours by then: report it.
resolve work/anchor-names.txt work/anchor-dnsx-after.jsonl
jqf dns.jq work/anchor-dnsx-after.jsonl > "$work/anchor-dns-after.tsv"
as_anchors "$JOB_DIR/owned.txt" "$mode" "$work/anchor-dns-after.tsv" "$work/pins.txt" "$self" > "$work/anchors-after.txt"
awk 'FILENAME == ARGV[1] { if ($2 == "resolves") now[$3 " " $1] = 1; next } !(($1 " " $2) in now) { print "anchor", $2, "moved-during-run" }' \
    "$work/anchors-after.txt" "$OUT/targets.txt" | LC_ALL=C sort -u > "$work/moved.txt"

# 5. Report: summary.txt (facts keyed by anchor, not address), changes.txt against the last ok run,
# unexpected.txt, and https-hosts.txt for jobs/testssl.
{
    cat "$work/names.facts"
    awk '{ print "anchor", $1, $2 }' "$OUT/anchors.txt"
    awk -F '\t' '$1 != "" { print "http", $1 ":" $2, $4, $5 }' "$work/http.tsv"
    awk 'FILENAME == ARGV[1] { label[$1] = $2; next } ($1 in label) { print "port", label[$1], $2 "/tcp" }' \
        "$OUT/targets.txt" "$work/open.tsv"
    awk -F '\t' 'FILENAME == ARGV[1] { split($0, t, " "); label[t[1]] = t[2]; next }
        ($1 in label) { print "service", label[$1], $2 "/tcp", $3, $4 }' "$OUT/targets.txt" "$work/services.tsv"
    awk 'FILENAME == ARGV[1] { if (!/^[ \t]*(#|$)/ && $2 == "name") lab[$3] = $1; next }
        { split($0, f, "\t"); if ((f[1] in lab) && f[4] != "") { n = split(f[4], a, ","); for (i = 1; i <= n; i++) print "ipv6", lab[f[1]], a[i] } }' \
        "$JOB_DIR/owned.txt" "$work/anchor-dns.tsv"
} | LC_ALL=C sort -u > "$OUT/summary.txt"
as_changes "${prev:+$prev/summary.txt}" "$OUT/summary.txt" > "$OUT/changes.txt"
{
    as_unexpected "$OUT/summary.txt" "$JOB_DIR/accepted.txt" "$JOB_DIR/declared.txt"
    cat "$work/moved.txt"
} > "$OUT/unexpected.txt"
as_https_hosts "$work/http.tsv" "$OUT/summary.txt" "$JOB_DIR/zones.txt" > "$OUT/https-hosts.txt"
{
    echo "mode: $mode"
    echo "previous ok run: ${prev:-none, so this run is a baseline}"
    echo "names: $(wc -l < "$work/names.txt") resolved, $(wc -l < "$work/http-names.txt") probed over HTTP"
    echo "targets: $(wc -l < "$OUT/targets.txt") addresses; open TCP ports: $(grep -c '^port ' "$OUT/summary.txt" || true)"
    echo "changes: $(grep -c '^[+-] ' "$OUT/changes.txt" || true); unexpected: $(wc -l < "$OUT/unexpected.txt")"
    echo "images: $SUBFINDER $DNSX $HTTPX $NAABU $CURL $JQ"
} > "$OUT/run-info.txt"
cat "$OUT/run-info.txt"
