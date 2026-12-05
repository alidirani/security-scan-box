# zap-staging: authenticated active DAST of staging

`jobs/zap-staging.sh` runs OWASP ZAP (`lib/zap/`, image pinned by digest) against staging's hosts
(`hosts.txt`), logged in as a scanner's own user, every Sunday at 08:30 UTC with a 240-minute limit
(its `cron` line).

The ZAP jobs share one engine (`lib/zap/run-inner.sh`, started by `lib/zap/launch.sh`):
- **zap-staging** (this job): active, logged in.
- **zap-prod**: passive, logged out (`jobs/zap-prod/README.md`).

## What keeps an active scan safe

- **Only our hosts.** A script inside ZAP rewrites any request to a host outside `hosts.txt` to a
  name that fails at DNS, with every header stripped, before it leaves ZAP. A redirect to your
  identity provider is stopped there. A response from any other host fails the run.
- **No writes.** The same script turns every non-read request (POST, PUT, PATCH, DELETE) into a
  GET, whatever scan rule sent it. The OpenAPI specs are filtered to GET before the import, and
  the history is checked afterwards for any other method.
- **No excluded paths.** `scope/exclusions.txt` (money, paid work, senders, admin, webhooks) is
  excluded from every context, dropped from the specs, and checked in the history afterwards.
- **A user with nothing to lose.** The scan user lives in its own identity connection, and the
  optional balance check refuses to scan unless it holds nothing it could spend.
- **Paced.** One host at a time, one thread, a delay between requests. A single 429 from the edge
  fails the run.
- **No token leaves the container.** The bearer is added by a rule that matches our hosts only; the
  plan, ZAP's log and the history that hold it stay in the container's `/tmp`; the run folder is
  grepped for both tokens at the end.
- **Fails closed.** A directive ZAP ignored, a script that didn't load, a missing tally or history,
  or no valid report: the run fails rather than report `ok`.

## Config (`jobs/zap-staging/`)

- `job.conf`: non-secret settings (CONTRACT rule 3): mode, the Auth0 realm and client, the budgets,
  the rate, `RUN_LIMIT_MINUTES` (equal to the cron `<limit>`; `tests/cron.sh` checks it) and
  `GATE_429_EXEMPT_HOSTS`. The password and client secret live only in
  `/etc/security-scans/zap-staging.env`.
- `hosts.txt`: the in-scope hosts, one per line; each gets its own ZAP context.
- `seeds.txt`: spider start URLs. `openapi.map` and `specs/`: OpenAPI specs to import.

## Files in each run

`upload.list` sends `request-counts.txt`, `findings.txt` and `changes.txt` to the results bucket;
everything else stays on the box.

- `request-counts.txt`: one line per host,
  `<host> responses=<n> 429=<n> 403=<n> 5xx=<n> blocked=<n> block_failed=<n>`. Counts only: no URL,
  body or header. `blocked` counts requests to other hosts that the script stopped (the control
  working, not a failure).
- `findings.txt`: one line per ZAP alert,
  `<risk> | <confidence> | <pluginId> | <alertName> | <host> | <count>` (`lib/zap/findings.jq`).
  Metadata only: never a URL, parameter or evidence.
- `changes.txt`: `+` and `-` lines against the previous `ok` run's `findings.txt`, keyed on plugin
  id and host (`lib/zap/changes.awk`), or `# baseline: no previous ok run`.
- `report.json`, `report.html`, `run.log`: ZAP's full reports and the log. They hold the values ZAP
  found, so they stay on the box.
