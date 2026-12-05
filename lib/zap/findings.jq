# lib/zap/findings.jq -- value-free findings summary from ZAP's traditional-json report.json.
# One line per alert: "<risk> | <confidence> | <pluginId> | <alertName> | <host> | <count>".
# Metadata ONLY: it never reads a uri, param, evidence, attack or otherinfo (those live in
# .instances[], which this does not touch, and in report.json/report.html, which stay on the box),
# so no value the scan found can leave the box through findings.txt. Alert names come from ZAP's own
# rule catalogue, not the scanned app; a '|' or newline in one is still squeezed to a space so the
# six fields stay parseable. Shared by lib/zap/run-inner.sh (as /common/findings.jq) and
# tests/zap-findings.sh so both exercise the same extraction.
.site[]? as $s
| ($s["@host"] // $s["@name"] // "") as $h
| $s.alerts[]?
| "\(.riskcode) | \(.confidence) | \(.pluginid) | \((.name // "") | gsub("[|\r\n]"; " ")) | \($h) | \(.count)"
