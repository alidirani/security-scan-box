# lib/zap/gate-429.awk -- the 429 count that FAILS the gate (run-inner.sh gate 6a): 429 responses on
# hosts that are NOT exempt. Input: the "<host> <status>" tally (same input as tally-counts.awk).
# Pass -v exempt="h1 h2 ..." (space-separated bare hosts, e.g. "api.staging.example.com"); the host is
# getURI().getHost() -- no scheme, no port. Exempt hosts' 429s are still counted and reported by
# tally-counts.awk in request-counts.txt; this file only decides the gate. Shared by run-inner.sh and
# tests/zap-tally.sh so both exercise the same code. Empty exempt list = zero tolerance (prod).
BEGIN { n = split(exempt, a, " "); for (i = 1; i <= n; i++) ex[a[i]] = 1 }
$2 == 429 && !($1 in ex) { c++ }
END { print c + 0 }
