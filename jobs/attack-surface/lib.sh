# shellcheck shell=sh
# Helpers for jobs/attack-surface.sh and tests/attack-surface.sh, in POSIX sh and awk. Everything
# they read from a scan is data (CONTRACT rule 7): it is compared and printed, never run or expanded.

# Cloudflare's published ranges (www.cloudflare.com/ips-v4, read 2026-11-01).
AS_CLOUDFLARE='173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18
108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15
104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22'
# Ranges that are never a target: private, loopback, link-local, shared (CGNAT), documentation,
# benchmarking, multicast and reserved.
AS_RESERVED='0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12
192.0.0.0/24 192.0.2.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/3'

# awk functions the checks share: okip(s) is a dotted-quad IPv4; incidrs(ip, list) is true when the
# address is in one of the space-separated CIDRs; never(ip) is true for an address that may never
# be a target (not an IPv4, the box's own, Cloudflare's or reserved; needs -v self, cf and rs).
AS_AWK='
function okip(s,   p, i) {
    if (split(s, p, ".") != 4) return 0
    for (i = 1; i <= 4; i++) if (p[i] !~ /^[0-9]+$/ || length(p[i]) > 3 || p[i] + 0 > 255) return 0
    return 1
}
function ipn(s,   p) { split(s, p, "."); return ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4] }
function incidrs(s, list,   c, n, i, b, base) {
    n = split(list, c, /[ \t\n]+/)
    for (i = 1; i <= n; i++) {
        if (split(c[i], b, "/") != 2) continue
        base = ipn(b[1])
        if (ipn(s) >= base && ipn(s) < base + 2 ^ (32 - b[2])) return 1
    }
    return 0
}
function never(s) { return !okip(s) || s == self || incidrs(s, cf) || incidrs(s, rs) }
'

# as_prev_ok <runs.log> <job> <reports dir>: prints the folder of the job's last ok run, or nothing
# (CONTRACT rule 8): an ok line only, at <reports dir>/<job>/<YYYY-MM-DD>[.n], and only if the
# folder still exists (retention deletes them after 183 days) and isn't a symlink.
as_prev_ok() {
    [ -r "$1" ] || return 0
    _d=$(awk -v j="$2" 'NF == 5 && $2 == j && $3 == "ok" && $4 ~ /^[0-9]+m$/ { d = $5 } END { print d }' "$1")
    _r=${_d#"$3/$2/"}
    [ -n "$_d" ] && [ "$_r" != "$_d" ] || return 0
    case $_r in
        [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]) ;;
        [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9].*)
            case ${_r#*.} in '' | *[!0-9]*) return 0 ;; esac
            ;;
        *) return 0 ;;
    esac
    if [ -d "$_d" ] && [ ! -L "$_d" ]; then printf '%s\n' "$_d"; fi
    return 0
}

# as_in_zones <zones.txt>: keeps the names on stdin that are a zone or a name inside one.
as_in_zones() {
    awk 'FILENAME == ARGV[1] { sub(/#.*/, ""); if (NF) zone[$1] = 1; next }
    /^[a-z0-9.-]+$/ { for (z in zone) if ($0 == z || substr($0, length($0) - length(z)) == "." z) { print; break } }' "$1" -
}

# as_scope_filter <exclusions.txt> <scratch file>: keeps the names on stdin whose http:// and
# https:// root URLs match none of the shared exclusion patterns (CONTRACT rule 6). A pattern check
# that fails drops the name; a list that can't be read fails the call.
as_scope_filter() {
    _rc=0
    grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$1" > "$2" || _rc=$?
    [ "$_rc" -le 1 ] || return "$_rc" # 1: a list of comments only, which excludes nothing
    while IFS= read -r _n; do
        _rc=1
        if [ -s "$2" ]; then
            _rc=0
            printf 'https://%s/\nhttp://%s/\n' "$_n" "$_n" | grep -E -q -f "$2" || _rc=$?
        fi
        [ "$_rc" -ne 1 ] || printf '%s\n' "$_n"
    done
}

# as_anchors <owned.txt> <mode> <anchor-dns.tsv> <pins> <self ip>: one line per anchor address,
# "label state address", where the address is - when there is none. States:
#   resolves      a target;
#   out-of-scope  a prod anchor in a non-prod run: resolved for naming, never probed;
#   exclude       never probed (owned.txt);
#   gone          its DNS name no longer resolves;
#   mismatch      a failed pin, an unknown kind or pin, or an address that may never be a target.
# <anchor-dns.tsv> holds dnsx's answers for the name anchors (name, status, A, AAAA, CNAME, tab-
# separated); <pins> holds "label ok" for each tls: pin that passed.
as_anchors() {
    awk -v mode="$2" -v self="$5" -v cf="$AS_CLOUDFLARE" -v rs="$AS_RESERVED" "$AS_AWK"'
    FILENAME == ARGV[1] { split($0, f, "\t"); dns[f[1]] = $0; next }
    FILENAME == ARGV[2] { if ($2 == "ok") pinok[$1] = 1; next }
    /^[ \t]*(#|$)/ { next }
    {
        label = $1; kind = $2; value = $3; env = $4; pin = $5
        scope = (mode == "full" || env != "prod") ? "resolves" : "out-of-scope"
        if (kind == "ip" && pin == "exclude") { print label, "exclude", (okip(value) ? value : "-"); next }
        if (kind == "name" && pin == "dns") {
            if (!(value in dns)) { print label, "gone", "-"; next }
            split(dns[value], f, "\t")
            n = (f[2] == "NOERROR" && f[3] != "") ? split(f[3], a, ",") : 0
            if (n == 0) { print label, "gone", "-"; next }
            bad = 0
            for (i = 1; i <= n; i++) if (never(a[i])) bad = 1
            if (bad) { print label, "mismatch", "-"; next }
            for (i = 1; i <= n; i++) print label, scope, a[i]
            next
        }
        if (kind == "ip" && (pin == "retained-ip" || pin ~ /^tls:./)) {
            if (never(value)) { print label, "mismatch", "-"; next }
            if (scope == "out-of-scope") { print label, scope, value; next }
            if (pin ~ /^tls:/ && !(label in pinok)) { print label, "mismatch", "-"; next }
            print label, "resolves", value
            next
        }
        print label, "mismatch", "-"
    }' "$3" "$4" "$1"
}

# as_check_targets <anchors.txt> <targets.txt> <self ip>: fails unless every target line's address
# belongs to a resolving anchor of the same label and may be a target. Runs before any probe.
as_check_targets() {
    awk -v self="$3" -v cf="$AS_CLOUDFLARE" -v rs="$AS_RESERVED" "$AS_AWK"'
    FILENAME == ARGV[1] { if ($2 == "resolves") ok[$3 " " $1] = 1; next }
    NF { if (NF != 2 || !(($1 " " $2) in ok) || never($1)) { print "not a target: " $0 > "/dev/stderr"; bad = 1 } }
    END { exit bad }' "$1" "$2"
}

# as_names <dns.tsv> <anchors.txt> <self ip>: one "name <fqdn> <class>" fact per resolved name.
# Classes:
#   excluded:<label>  an address of an excluded anchor (never probed);
#   reserved:<addr>   a private, loopback, link-local or other reserved address, or the box's own
#                     (never probed: an in-zone name or its CNAME target must not steer the
#                     scanner at internal hosts or the metadata service);
#   owned:<labels>    every address is one of our anchors';
#   proxied           Cloudflare addresses and no CNAME: a proxied record in our zone;
#   vendor:<target>   anything else (the last CNAME, or the first address);
#   dangling:<target> a CNAME with no address; nxdomain, no-address or dns-<status> otherwise.
as_names() {
    awk -v self="$3" -v cf="$AS_CLOUDFLARE" -v rs="$AS_RESERVED" "$AS_AWK"'
    FILENAME == ARGV[1] {
        if ($2 == "exclude" && $3 != "-") excl[$3] = $1
        else if (($2 == "resolves" || $2 == "out-of-scope") && $3 != "-") own[$3] = own[$3] == "" ? $1 : own[$3]
        next
    }
    {
        split($0, f, "\t"); host = f[1]
        if (host !~ /^[a-z0-9.-]+$/) next
        if (f[2] == "NXDOMAIN") { print "name", host, "nxdomain"; next }
        if (f[2] != "NOERROR") { print "name", host, "dns-" tolower(f[2]); next }
        na = f[3] == "" ? 0 : split(f[3], a, ",")
        nc = f[5] == "" ? 0 : split(f[5], c, ",")
        if (na == 0) { print "name", host, (nc > 0 ? "dangling:" c[nc] : "no-address"); next }
        allcf = 1; allown = 1; labels = ""; ex = ""; rsv = ""
        for (i = 1; i <= na; i++) {
            if (!okip(a[i]) || a[i] == self || incidrs(a[i], rs)) rsv = a[i]
            if (a[i] in excl) ex = excl[a[i]]
            if (!incidrs(a[i], cf)) allcf = 0
            if (!(a[i] in own)) allown = 0
            else if (index("+" labels "+", "+" own[a[i]] "+") == 0) labels = labels (labels == "" ? "" : "+") own[a[i]]
        }
        if (ex != "") print "name", host, "excluded:" ex
        else if (rsv != "") print "name", host, "reserved:" rsv
        else if (allown) print "name", host, "owned:" labels
        else if (allcf && nc == 0) print "name", host, "proxied"
        else print "name", host, "vendor:" (nc > 0 ? c[nc] : a[1])
    }' "$2" "$1"
}

# as_changes <previous summary.txt, or empty> <summary.txt>: "+ fact" and "- fact" lines in fact
# order; with no previous ok run, a baseline: the marker line, then every fact with "+".
as_changes() {
    if [ -z "$1" ] || [ ! -r "$1" ]; then
        echo '# baseline: no previous ok run'
        awk '{ print "+ " $0 }' "$2"
        return 0
    fi
    LC_ALL=C comm -3 "$1" "$2" | awk '{ if (substr($0, 1, 1) == "\t") print "+ " substr($0, 2); else print "- " $0 }'
}

# as_unexpected <summary.txt> <accepted.txt> <declared.txt>: the facts that need a person:
# an open port that isn't accepted, an anchor that's gone or a mismatch, a dangling or reserved
# name, a declared name that lost its address (nxdomain, no-address, a DNS error), and a name that
# is neither declared nor accepted.
as_unexpected() {
    awk '
    FILENAME == ARGV[1] {
        sub(/#.*/, "")
        if (NF == 3 && $1 == "port") acc[$1 " " $2 " " $3] = 1
        else if (NF == 2 && $1 == "name") acc[$1 " " $2] = 1
        next
    }
    FILENAME == ARGV[2] { sub(/#.*/, ""); if (NF) dec[$1] = 1; next }
    $1 == "port" { if (!(($1 " " $2 " " $3) in acc)) print; next }
    $1 == "anchor" { if ($3 == "gone" || $3 == "mismatch") print; next }
    $1 == "name" && $3 ~ /^(dangling|reserved):/ { print; next }
    $1 == "name" && ($2 in dec) { if ($3 == "nxdomain" || $3 == "no-address" || $3 ~ /^dns-/) print; next }
    $1 == "name" && $3 != "nxdomain" { if (!(("name " $2) in acc)) print; next }
    ' "$2" "$3" "$1"
}

# as_https_hosts <http.tsv> <summary.txt> <zones.txt>: "host:port" for each name in our zones that
# completed TLS in this run on an endpoint we own (proxied in our zone, or owned addresses), for
# jobs/testssl (CONTRACT rule 8). <http.tsv>: host, port, scheme, status, issuer (tab-separated).
as_https_hosts() {
    awk '
    FILENAME == ARGV[1] { sub(/#.*/, ""); if (NF) zone[$1] = 1; next }
    FILENAME == ARGV[2] { if ($1 == "name" && ($3 == "proxied" || $3 ~ /^owned:/)) ours[$2] = 1; next }
    {
        split($0, f, "\t")
        if (f[3] != "https" || !(f[1] in ours) || f[1] !~ /^[a-z0-9.-]+$/ || f[2] !~ /^[1-9][0-9]*$/) next
        for (z in zone) if (f[1] == z || substr(f[1], length(f[1]) - length(z)) == "." z) { print f[1] ":" f[2]; break }
    }' "$3" "$2" "$1" | LC_ALL=C sort -u
}

# as_services <file.gnmap>...: "address<TAB>port<TAB>service<TAB>product version" for each open
# TCP port in nmap's grepable output. nmap writes / in a field as |; anything unusual becomes _.
as_services() {
    awk '
    index($0, "\tPorts: ") {
        ip = $2; s = $0
        sub(/.*\tPorts: /, "", s); sub(/\t.*/, "", s)
        n = split(s, ports, /, /)
        for (i = 1; i <= n; i++) {
            split(ports[i], f, "/")
            if (f[2] != "open" || f[3] != "tcp" || f[1] !~ /^[0-9]+$/) continue
            svc = f[5]; ver = f[7]
            gsub(/[^A-Za-z0-9._:+()=|-]/, "_", svc); gsub(/[^A-Za-z0-9._:+()=|, -]/, "_", ver)
            print ip "\t" f[1] "\t" (svc == "" ? "unknown" : svc) "\t" ver
        }
    }' "$@"
}
