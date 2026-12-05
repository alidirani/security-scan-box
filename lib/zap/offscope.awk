# lib/zap/offscope.awk -- the off-scope detective (run-inner.sh gate 6a): hosts that returned a real
# RESPONSE (numeric status) but are NOT in the allow-list, i.e. the httpsender host-block failed and a
# third party answered. A "<host> BLOCKED" line (the block working, from sendingRequest) is not a
# response and is ignored. Pass -v allow="h1 h2 ..." (space-separated in-scope bare hosts). Prints
# "<host>(<count>) " for every off-scope responder; empty output means none (the control held).
# Shared by run-inner.sh (as /common/offscope.awk) and tests/zap-tally.sh so both exercise the same code.
BEGIN { n = split(allow, a, " "); for (i = 1; i <= n; i++) ok[a[i]] = 1 }
$2 ~ /^[0-9]+$/ && !($1 in ok) { c[$1]++ }
END { for (h in c) printf "%s(%d) ", h, c[h] }
