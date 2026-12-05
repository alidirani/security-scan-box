# zap-prod: passive DAST of prod

`jobs/zap-prod.sh` runs OWASP ZAP (`lib/zap/`, the same engine as zap-staging) in passive mode,
logged out, against the prod hosts (`hosts.txt`), every Sunday at 01:00 UTC with a 60-minute limit
(its `cron` line). GET only, no attacks, no OpenAPI import, no credentials (CONTRACT rule 6). The
paths in `scope/exclusions.txt` are excluded, and the engine's script rewrites any non-read method
to GET, so even the spider can't submit a form.

## Config (`jobs/zap-prod/`)

- `job.conf`: `MODE=passive`, `AUTH=0`, the spider and passive budgets, and `RUN_LIMIT_MINUTES`.
  No exempt hosts: a single 429 on prod fails the run.
- `hosts.txt`, `seeds.txt`: the in-scope prod hosts and the spider's start URLs.

## Files in each run

The same as zap-staging (`jobs/zap-staging/README.md`): `request-counts.txt`, `findings.txt` and
`changes.txt` go to the results bucket; `report.json`, `report.html` and `run.log` stay on the box.
