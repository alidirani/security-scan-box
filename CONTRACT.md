# The job format and the rules of the box

Everything a scan job may assume, and everything it must do. A PR that adds or changes a job is
reviewed against this file.

## The box

- Ubuntu, with Docker (Ubuntu's `docker.io`, rootful) and cron. All times are UTC.
- Logins: `root`, and `agent`, an admin with sudo and docker that runs the box day to day (a
  person, or an ops agent). The box holds no production credentials and no GitHub credentials:
  that, not the login list, is the trust boundary (README, "Trust").
- Scans leave from the box's own IPv4. No VPN runs on the box, and `run-scan` checks this before
  every job.
- **Maintenance window, 21:00–22:15 UTC:** updates install from 21:00, and the box reboots at 22:00
  if one needs it. No scan may run then; `tests/cron.sh` checks every schedule against it.

## Paths

| Path | What | Owner, mode |
|---|---|---|
| `/opt/security-scans/` | a copy of the repo's `main`, written by `./deploy` | root, 0755 |
| `/opt/security-scans/box.conf` | the box's non-secret settings: egress check URLs, extra key pattern, results bucket | root, 0644 |
| `/opt/security-scans/jobs/<name>.sh` | one scan | root, 0755 |
| `/opt/security-scans/jobs/<name>/` | that scan's inputs (plans, specs, target lists), mounted read-only | root, 0755 |
| `/opt/security-scans/scope/exclusions.txt` | the one shared exclusion list (rule 6); its folder is passed to jobs as `$SCOPE` and mounted read-only at `/scope` | root, 0644 |
| `/opt/security-scans/lib/<tool>/` | code shared by a tool's jobs (the ZAP engine), mounted read-only at `/common` | root, 0755 |
| `/opt/security-scans/cron` | every schedule, installed as `/etc/cron.d/security-scans` | root, 0644 |
| `/opt/security-scans/upload`, `upload.list` | the uploader, and the one list of what may leave the box | root, 0755 and 0644 |
| `/opt/security-scans/DEPLOYED`, `.manifest` | the deployed commit and time; a hash of every deployed file | root, 0644 |
| `/etc/security-scans/<name>.env` | that job's secret values as `KEY=value` lines; an admin creates it on the box | root, 0600 (dir 0700) |
| `/etc/security-scans/_results.env` | the results bucket's write-only key. No job can be named `_results`, so no job gets it | root, 0600 |
| `/srv/security-scans/running/` | runs in progress; each moves to `reports/` after the secret check | root, 0700 |
| `/srv/security-scans/reports/<name>/<YYYY-MM-DD>[.n]/` | one run: the job's files plus `run.log`, and `meta.json` once uploaded | root, readable by every login |
| `/srv/security-scans/reports/runs.log` | one line per run | root, 0644 |
| `/srv/security-scans/upload.log` | `upload`'s output for each run, access key IDs masked | root, 0600 |
| `/srv/security-scans/trials/<name>.sh`, `<name>/` | a trial's script and inputs | agent, 0755 |

## Adding a scan (one PR)

1. **`jobs/<name>.sh`**: POSIX `sh` with `set -eu`. It writes its report files into `$OUT`, an
   empty folder, and exits 0 on success. It gets:
   - `JOB`: its name;
   - `OUT`: the run folder, which only root can reach until the run ends;
   - `JOB_DIR`: `jobs/<name>/`, which may not exist;
   - `ENV_FILE`: `/etc/security-scans/<name>.env`, which exists only if an admin created it;
   - `SCOPE`: the folder holding `exclusions.txt` (rule 6); a job that needs it mounts the folder
     read-only (`-v "$SCOPE:/scope:ro"`);
   - `SCAN_IP`: the box's own IPv4, as the egress check read it (never a target);
   - `SCAN_UA`: `security-scans (<name>)`.
2. **`jobs/<name>/`**, if the job needs inputs.
3. **One line in `cron`:** `<min> <hour> <dom> <mon> <dow> root /opt/security-scans/run-scan <name> <limit>`.
   `<limit>` is a `timeout` duration such as `30m` or `6h`. Start time plus limit plus 5 minutes (the
   2-minute kill grace, cleanup and the upload) must stay clear of 21:00–22:15.
4. **One line in `upload.list`:** `<job> <target> [<file> ...]`, naming the summaries without values
   that go to the results bucket. A job with none sends only its `meta.json`. Those files become
   part of the job's interface: its README names them.
5. **Secrets:** if the job needs any, the PR says which keys, and an admin creates the env file on
   the box.
6. **After the merge,** someone runs `./deploy`.

## What `run-scan` does

1. **One scan at a time.** It waits for a running scan for up to 12 hours; after that it logs
   `skipped`.
2. **Egress check.** It refuses to start unless both of these hold:
   - the box has no VPN interface (`wt*`, `wg*`, `tun*`, `tailscale*`);
   - the `ip=` from `TRACE_URL` (a Cloudflare trace on a scanned host) is the box's own IPv4 from
     `OWN_IP_URL` (the provider's metadata service).

   A split-tunnel VPN sends only some domains through the tunnel, so a public "what's my IP"
   service alone wouldn't see it. The trace tests the route the scans actually take.
   - A VPN interface or a different IP: `refused egress`.
   - Interfaces that can't be listed, or an IP or trace that can't be read after 3 tries, 10 s
     apart: `refused egress-unverified`. That scan is refused too.
3. **Runs the job** in a fresh folder under `running/`, with the variables above. Its stdout and
   stderr go to `run.log` in that folder.
4. **The limit.** At the limit it sends TERM, then KILL two minutes later. Then it removes any
   container labelled `security-scans.job=<name>`. If that fails, the state is `failed cleanup`: a
   scanner may still be running, so the folder stays root-only.
5. **Secret check.** It greps the folder for:
   - every value of 8 characters or more in the job's env file;
   - JWT-shaped strings;
   - AWS access key IDs and GitHub, Slack and Stripe tokens;
   - `KEY_PATTERN` from `box.conf`, the shape of your own API keys.

   A job can also flag a secret itself by leaving `SECRET-FOUND.txt` in the folder (rule 4). A grep
   that fails counts as a match. On a match or a flag, the state is `failed secret-in-report`, the
   folder becomes root-only, and `SECRET-FOUND.txt` names the files and the kind of match, never
   the value.
6. **Publishes.** It makes the folder readable by every login (unless step 4 or 5 kept it root-only)
   and moves it to `reports/<name>/<YYYY-MM-DD>[.n]/`. If the move fails, the folder stays in
   `running/` and the state is `failed publish`, unless a worse state already applies.
7. **Uploads.** For a job in the repo whose state is `ok`, `timeout` or `failed <code>`, it runs
   `upload`. If that fails, an `ok` run becomes `failed upload`; any other state stays. Trials, and
   runs kept root-only or left in `running/`, never leave the box.
8. **Logs** one line to `runs.log`:
   `2026-12-06T01:00:03Z zap-prod ok 41m /srv/security-scans/reports/zap-prod/2026-12-06`

- **States:** `ok`, `failed <code>`, `timeout`, `skipped`, `refused egress`,
  `refused egress-unverified`, `failed cleanup`, `failed publish`, `failed upload`,
  `failed secret-in-report`.
- **Retention:** a daily cron line deletes run folders older than 183 days.
- **Daily check:** `jobs/selfcheck.sh` runs a pinned busybox and compares `/opt/security-scans` and
  the cron file with `.manifest`. It also looks for schedules outside the cron file: a file in
  `/etc/cron.d` or the periodic folders that no package owns, a package's cron file changed by hand,
  or a crontab for root or agent. Any of these fails it.

## Trials

A trial tries a job out before its PR: `sudo /opt/security-scans/run-scan trial-<name> <limit>`.
- It runs `/srv/security-scans/trials/<name>.sh`, with `JOB_DIR` set to
  `/srv/security-scans/trials/<name>/` and `ENV_FILE` set to `/dev/null`, so it gets no credentials.
- Every step above applies, and a trial never goes to the results bucket.
- A trial hits staging only, with no third-party hosts and none of the excluded paths (rule 6).
  Nobody reviews its targets, so these limits are strict. They're rules for whoever runs trials,
  not enforced: a trial runs as root like any job.

## Results bucket

The bucket `terraform/results-bucket` creates, where whoever triages results reads them. The box
only writes there.

- **Layout:** `box/<name>/<YYYY-MM-DD>[.n]/`, named like the run folder: the files `upload.list`
  names for the job, then `meta.json`, written last. A `meta.json` there means every file its
  `files` lists arrived. A listed summary the run didn't write is left out of `files`.
- **`meta.json`**, one line, written by `upload` from run-scan's values and the repo, never from the
  scan's own files, and kept in the run folder too:
  `{"schema":1,"source":"box","tool":"<name>","version":"security-scan-box <commit>","target":"<from upload.list>","commit":"<DEPLOYED>","run":"<name>/<folder>","start":"…Z","end":"…Z","result":"ok|timeout|failed <code>","files":[…]}`
- **What may leave the box**, all checked by `upload`:
  - only files `upload.list` names for the job, with summary names
    (`^[a-z0-9][a-z0-9-]*\.(txt|md)$`). Raw reports (`report.json`, `*.html`, `*.jsonl`),
    `run.log` and `SECRET-FOUND.txt` can never be listed. The values a scan finds stay on the box;
  - only regular files: a symlink is skipped;
  - only from a published run folder (0755), never from a root-only one.
- **How it goes:** one `docker run` of the AWS CLI, pinned by digest, read-only, no capabilities, the
  staged copies mounted read-only, the key only through `--env-file`. Single `s3api put-object`
  calls, never `aws s3 cp`: an SSE-KMS multipart upload needs `kms:Decrypt`, which the key doesn't
  have. No encryption headers: the bucket's own key encrypts every object. At most 2 minutes.
- **The key** belongs to a write-only IAM user: it can put objects under `box/`, only from the box's
  IP, and can't read, list or delete anything. Nobody can delete an object; lifecycle rules expire
  them after 183 days, and replaced versions 30 days later.
- **`failed upload`:** the run is complete on the box; only its copy in the bucket is missing. Retry
  with `sudo /opt/security-scans/upload <name> <run folder>`, which reuses the run's `meta.json`.

## Rules for every job (checked in its PR)

1. **Images are pinned by digest** (`image@sha256:…`). A comment may name the tag.
2. **Containers** use `docker run --rm --label "security-scans.job=$JOB" -v "$OUT:/out" -v "$JOB_DIR:/job:ro" …`.
   No `--privileged` and no Docker socket. Extra capabilities only when the scan needs them.
3. **Credentials** come only through `--env-file "$ENV_FILE"`. The file holds secret values only:
   usernames, URLs and other settings go in `jobs/<name>/`, since the secret check would flag them.
   Never on a command line (`ps` shows it), never echoed, never written to `$OUT`. Scanner logins
   are non-prod accounts that can't spend or change anything that matters.
4. **Reports** carry no tokens, cookies or auth headers: configure the tool to leave them out. The
   secret check is only a backstop: it catches the job's own values, JWTs and key shapes, but not
   cookies or opaque session ids. A job that fetches a token at runtime greps `$OUT` for that exact
   token, writes `SECRET-FOUND.txt` naming the files on a match, and exits non-zero. Trap TERM, so
   that grep also runs when the job is stopped at its limit.
5. **User-Agent:** send `$SCAN_UA` where the tool allows it, so scan traffic is easy to spot. It's
   for identification only: no WAF rule may trust it.
6. **Scope:** active scans on staging only, passive on prod, and the paths in
   `scope/exclusions.txt` (money, paid work, senders, admin, webhooks) excluded everywhere. Every
   job and every trial uses that one list; `tests/exclusions.sh` checks no job carries a copy.
7. **`$OUT`** holds plain files only. Whoever reads them, on the box or in the bucket, treats them
   as untrusted text: a scanned site wrote part of them.
8. **Earlier runs.** A job may read `runs.log` and earlier run folders, read-only, as input: only the
   folder of a run whose state is `ok`, at a path of the form `reports/<name>/<YYYY-MM-DD>[.n]`. A
   job runs as root, so file modes won't keep it out of a quarantined folder; this check does. A
   file that another job reads is part of the writing job's interface: its README names it.
