# lib/zap/changes.awk -- diff this run's findings.txt against the previous ok run's, keyed on
# pluginId + host (fields 3 and 5 of "<risk> | <conf> | <plugin> | <name> | <host> | <count>"). A
# (plugin, host) new this run prints "+ <line>"; one gone prints "- <previous line>"; a pair in both
# is unchanged, so a count or risk change on the same plugin+host is not reported as a new finding
# (a triager can fingerprint a ticket on plugin+host). Pass the previous findings.txt
# first, then this run's. Output is unsorted; the caller sorts. Shared by run-inner.sh (as
# /common/changes.awk) and tests/zap-findings.sh.
# Distinguish the two files by name, not NR==FNR: an EMPTY previous findings.txt (a prior ok run with
# zero findings, which launch.sh still mounts) contributes no records, so NR==FNR would mis-read the
# current run as the previous one and mark every finding "-". ARGV[1] is the previous findings.txt.
BEGIN { FS = " \\| "; prevfile = ARGV[1] }
FILENAME == prevfile { prev[$3 "\t" $5] = $0; next }
{ k = $3 "\t" $5; cur[k] = 1; if (!(k in prev)) print "+ " $0 }
END { for (k in prev) if (!(k in cur)) print "- " prev[k] }
