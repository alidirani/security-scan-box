# lib/zap/tally-counts.awk -- summarize the deny-writes tally (run-inner.sh gate 6a). Input: one
# "<host> <status>" line per response, plus "<host> BLOCKED" per off-scope request the host allow-list
# neutralized before it left ZAP, plus "<host> BLOCK-FAILED" if every rewrite of such a request threw.
# Output: one line per host, "<host> responses=<n> 429=<n> 403=<n> 5xx=<n> blocked=<n> block_failed=<n>",
# unsorted (caller sorts). `responses` counts real responses only (a BLOCKED/BLOCK-FAILED attempt is not
# a response; gate 6a fails the run on any block_failed). Counts only -- no URL, body or
# header, so no token can leak. Shared by run-inner (as /common/tally-counts.awk) and tests/zap-tally.sh,
# so both exercise the same code. 403 and 5xx are surfaced because ZAP's passive scan does not flag them
# (500s an app logs are invisible to ZAP otherwise).
{
    seen[$1] = 1
    if ($2 == "BLOCKED") { nblk[$1]++; next }
    if ($2 == "BLOCK-FAILED") { nbf[$1]++; next }
    resp[$1]++
    if ($2 == 429) n429[$1]++
    if ($2 == 403) n403[$1]++
    if ($2 ~ /^5[0-9][0-9]$/) n5xx[$1]++
}
END {
    for (h in seen) printf "%s responses=%d 429=%d 403=%d 5xx=%d blocked=%d block_failed=%d\n", h, resp[h] + 0, n429[h] + 0, n403[h] + 0, n5xx[h] + 0, nblk[h] + 0, nbf[h] + 0
}
