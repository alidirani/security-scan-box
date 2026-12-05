# security-scan-box

[![ci](https://github.com/alidirani/security-scan-box/actions/workflows/ci.yml/badge.svg)](https://github.com/alidirani/security-scan-box/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A small server that scans your own infrastructure every week, and the rules that keep the scanner
from becoming a problem itself.

It runs four scans from cron: the attack surface (DNS names, open ports, services), TLS on every
HTTPS endpoint, a passive OWASP ZAP scan of prod, and an authenticated active ZAP scan of staging.
Each week's results are compared with the last good run, so what you read is what changed. Only
summaries without values leave the box, to an S3 bucket a person or an ops agent reads.

It comes from the scanning box I built and run for a production platform, made generic.

## What it scans

| Job | When (UTC) | What it does | Touches |
| --- | --- | --- | --- |
| [`attack-surface`](jobs/attack-surface/README.md) | Sun 03:00 | Lists every public name in your zones (passive DNS sources), probes each with one `GET /`, port-scans only the addresses you own, and diffs it all against last week | DNS; one request per name; your own addresses only |
| [`testssl`](jobs/testssl/README.md) | Sun 06:00 | testssl.sh on every HTTPS endpoint, including the names attack-surface found: expiry, chain, protocols, ciphers, HSTS, known vulnerabilities, grade | `GET /` only |
| [`zap-prod`](jobs/zap-prod/README.md) | Sun 01:00 | OWASP ZAP, passive and logged out | GET only, prod |
| [`zap-staging`](jobs/zap-staging/README.md) | Sun 08:30 | OWASP ZAP, active, logged in as a scanner user, with the API's OpenAPI spec | staging only |
| `selfcheck` | daily 05:00 | Docker works, the deployed files match the commit, nothing is scheduled outside the cron file | the box |

## How a run works

```mermaid
flowchart LR
    cron[cron] --> rs[run-scan]
    rs -- "1 lock: one scan at a time<br/>2 egress: own IP, no VPN" --> job[job: pinned containers,<br/>no capabilities]
    job --> out[run folder,<br/>root-only]
    out -- "3 time limit, then cleanup<br/>4 secret check" --> q{secret found?}
    q -- yes --> quarantine[stays root-only,<br/>never leaves the box]
    q -- no --> pub[published run]
    pub -- "5 upload: listed summaries only" --> s3[(S3: write-only key,<br/>from the box's IP)]
    s3 --> reader((person or<br/>ops agent))
```

## The rules that keep the scanner safe

**Where the traffic comes from**
- Scans leave from the box's own IP, never through a VPN. Your VPN and office IPs are usually
  trusted by the WAF, so a scan from them would test nothing. Before every job, `run-scan` checks
  that there is no VPN interface **and** that Cloudflare sees the box's own IP on a scanned host.
  It checks both because a split-tunnel VPN carries only some domains.

**What a scan may touch**
- One shared exclusion list (`scope/exclusions.txt`: payments, paid work, senders, admin,
  webhooks) applies to every job. A test checks that no job carries its own copy.
- Active scans run on staging only, passive on prod.
- The port scan touches only addresses in `owned.txt`, each pinned by DNS or a TLS handshake. Every
  target is checked again just before the first probe. A name that resolves to a private
  address, the metadata service or the box itself is never probed.
- Inside ZAP, a script stops every request to a host outside the job's list (a redirect to the
  identity provider included) and turns every write into a GET, whatever rule sent it. Afterwards
  the gates check the full history for both. A single 429 from the edge fails the run.

**What can leave the box**
- Every run folder is grepped for the job's own secrets, JWTs and common key shapes before it's
  published. A hit quarantines the run: it stays root-only and never leaves the box.
- Only files `upload.list` names for the job, with summary names (`*.txt`, `*.md`), go to S3. Raw
  reports, logs and evidence stay on the box. The S3 key can only write, only under `box/`, and only
  from the box's IP. Nobody can delete a result.

**How the box changes**
- `./deploy` copies the committed files of `main` only. It never rolls the box back and never swaps
  files under a running scan. It writes a manifest that the daily self-check compares against.
- The box has no GitHub credentials and no production access. Each job's scanner login, if it has
  one, is a staging user that can't spend or change anything that matters.

**When things go wrong**
- Each job has a time limit, then TERM, then KILL, then container cleanup. If the cleanup fails,
  the folder stays root-only.
- A scan that can't be verified fails. That covers a ZAP directive silently ignored, a missing
  request tally, or no valid report.
- Every run gets one line in `runs.log`: `ok`, `timeout`, `failed <code>`, `refused egress`,
  `failed secret-in-report` and so on.

The full contract every job follows is [`CONTRACT.md`](CONTRACT.md).

## Layout

```
run-scan            runs one job: lock, egress check, limit, cleanup, secret check, publish, upload
upload, upload.list the uploader, and the one list of what may leave the box
deploy              copies merged main to the box, atomically, under the scan lock
setup.sh            prepares a fresh Ubuntu box
cron                every schedule (UTC), clear of the 21:00-22:15 maintenance window
box.conf            the box's non-secret settings
jobs/               one script per scan; its inputs in jobs/<name>/
lib/zap/            the shared ZAP engine: plan generator, deny-writes script, post-scan gates
scope/              the shared exclusion list
terraform/results-bucket/   the S3 bucket, KMS key, write-only box user and reader policy
tests/              ten offline test suites
```

## Build the box

1. **A server** at any provider with a metadata service (Hetzner, DigitalOcean…), Ubuntu 24.04,
   with memory to spare for ZAP (a Java app). Firewall: SSH from your admin address only, nothing
   else inbound. Then
   `scp setup.sh scan-box: && ssh scan-box 'AGENT_PUBKEY="ssh-ed25519 …" sh setup.sh'`.
2. **The results bucket:** apply [`terraform/results-bucket`](terraform/results-bucket) with the box's IP and your
   readers. Then create the box's key straight into its file on the box. The secret is never
   printed and never stored in Terraform state:
   ```sh
   aws iam create-access-key --user-name scan-box-results \
     --query 'AccessKey.[AccessKeyId,SecretAccessKey]' --output text \
     | ssh scan-box 'umask 077; f=/etc/security-scans/_results.env; read -r i s && [ -n "$i" ] && [ -n "$s" ] && printf "AWS_ACCESS_KEY_ID=%s\nAWS_SECRET_ACCESS_KEY=%s\n" "$i" "$s" > "$f.new" && mv "$f.new" "$f" && echo written'
   ```
   It replaces the file only when both values arrived, and must print `written`.
3. **Your settings:** `box.conf` (metadata URL, a Cloudflare trace URL on one of your hosts, the
   bucket), and each job's inputs in `jobs/<name>/`: zones, owned addresses, hosts. As shipped,
   every example name and address is a placeholder that probes nothing. `run-scan` refuses every
   scan until `TRACE_URL` points at a real host.
4. **Secrets**, for zap-staging only: `/etc/security-scans/zap-staging.env` (root, 0600) with
   `ZAP_SCAN_PASSWORD=…`.
5. **Deploy** from a checkout of `main`: `git fetch && git switch --detach origin/main && ./deploy`.
6. **Try each job first:** `sudo /opt/security-scans/run-scan attack-surface-nonprod 1h`, then read
   `/srv/security-scans/reports/runs.log`.

## Reading the results

- On the box: `runs.log`, and each run's folder under `/srv/security-scans/reports/<job>/`.
- In S3: `box/<job>/<date>/`, the summaries plus a `meta.json` written last. A `meta.json` there
  means the run arrived whole.
- Start with `changes.txt`: only what's new or gone since the last good run. Then `unexpected.txt`
  for attack-surface and `findings.txt` for the others.

An ops agent can triage these: a weekly job reads the bucket and opens a ticket per new finding.
[secure-ai-agent-ops](https://github.com/alidirani/secure-ai-agent-ops) shows how to give an agent
that job without giving it production.

## Trust

| Who | Can |
| --- | --- |
| root, agent login | everything on the box. That's why the box holds no production credentials, no GitHub credentials, and only a write-only S3 key |
| A scanned site | write text into reports. Every summary is built from parsed, filtered fields, and readers treat it as untrusted |
| The S3 key, if stolen | add files under `box/`, from the box's IP only. Read, list or delete nothing |
| A reader | read results. Not write, not delete |

## Tests and CI

Every pull request runs:

- **300 checks in ten offline suites**, with Docker, SSH, AWS and the scanners mocked:
  - `run-scan`: egress refusals, the time limit, secret quarantine, failed cleanup and publish, upload states;
  - `upload`: what may leave, `meta.json`, refusals, key masking, a hung Docker;
  - `deploy`: never rolls back, never under a running scan, races;
  - the cron window, and that the exclusion list exists once;
  - the ZAP plan: look-alike hosts refused, the bearer scoped to our hosts, writes blocked, budgets, the repo's own job configs;
  - the ZAP tally and findings: no value leaks;
  - testssl parsing and target validation;
  - attack-surface scope (which addresses may ever be probed), names, diffs, and the input files.
- **5 Terraform tests** against a mocked AWS provider, covering the bucket policy, the write-only
  user, the key policy and input validation. Plus `terraform fmt`, `validate` and TFLint.
- **shellcheck** on every script (CI fails if one is missing from the list), **actionlint**, and
  **Trivy** config and secret scans.

## License

MIT. Built by [Ali Dirani](https://github.com/alidirani), DevOps / Platform Engineer. I set up
security scanning and the guardrails around it for teams that want to find their exposures before
someone else does.
