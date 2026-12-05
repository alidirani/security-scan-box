# testssl: weekly TLS check

`jobs/testssl.sh` runs testssl.sh 3.2.4 in Docker, one host at a time, every Sunday at 06:00 UTC
with a 2 h limit (its `cron` line).

## Targets

- `zones.txt` in this folder: the zones a target must be in.
- `hosts` in this folder: `<host>:<port> <profile>` per line, `#` comments. A malformed line stops
  the run (exit 2).
- Names from the latest `ok` run of `attack-surface` (CONTRACT rule 8): its `https-hosts.txt`, one
  `host:port` per line.
  - Lines that aren't a name in one of `zones.txt`'s zones with a port from 1 to 65535 are dropped
    and counted.
  - A name our list doesn't hold gets the `cert` profile; at most 200 of them per run.
  - Each value reaches testssl as one argument, never as an option or through `--file`.
  - Only the `testssl` job reads this list; trials don't.
- A trial (`trial-testssl`) tests staging names only. A staging name has a label that is, or ends
  in, `stg` or `staging` (`staging_name` in the script: change it to match your convention).

## Profiles

| Profile | What runs | Used for |
|---|---|---|
| `full` | testssl's default run: protocols, ciphers, forward secrecy, certificates, HTTP headers, vulnerabilities, client simulation and the grade | staging names only; the job runs any other name listed as `full` as `passive` |
| `passive` | the same with `--ids-friendly`, which leaves out Heartbleed, CCS injection, Ticketbleed and ROBOT. testssl gives no grade without them | prod |
| `cert` | one `openssl s_client` handshake, verified against testssl's Mozilla store; only the verify result, issuer and end date are kept | names vendors serve, and attack-surface's extra names |

Every request goes to `https://<host>/` (two or three `GET /` per host, with
`User-Agent: security-scans (testssl)`), so no excluded endpoint is touched (rule 6). No
`--phone-out`, so no OCSP or CRL calls to CAs.

## Files in each run

- `targets.txt`: each target and its profile.
- `json/<host>_<port>.json`: testssl's flat JSON.
- `cert/<host>_<port>.txt`: a `cert` check's verify result, issuer and end date.
- `summary.txt`: sorted facts, one per line: `<host:port> <check> <result> <detail>`.
  - checks: `status`, `expiry`, `chain`, `name`, `protocols`, `ciphers`, `hsts`, `vuln`, `grade`,
    `http`;
  - results: `ok`, `finding`, `note`, `unknown`, and for `status` also `unreachable`, `incomplete`
    (cut off) and `error` (no testssl output);
  - details are stable from week to week: dates rather than days left, and no IP addresses.
- `findings.txt`: three `#` lines (the date, `<n> tested, <n> reached`, the attack-surface run used),
  then every fact whose result is `finding` and every `status` other than `ok`.
- `changes.txt`: `- <fact>` and `+ <fact>` lines against `summary.txt` in the previous `ok` run of
  the same job. With none, the first line is `# baseline: no previous ok run` and every fact gets `+`.

No other job reads these files yet; rule 8 makes them an interface once one does.
`findings.txt`, `changes.txt` and `summary.txt` also go to the results bucket (`upload.list`,
CONTRACT.md "Results bucket"). The JSON and certificate files stay on the box.

## Findings

| Check | A finding when |
|---|---|
| `expiry` | a served or intermediate certificate ends in under 21 days |
| `chain`, `name` | the chain of trust fails, or the certificate doesn't match the name |
| `protocols` | SSLv2, SSLv3, TLS 1.0 or TLS 1.1 is offered |
| `ciphers` | NULL, anonymous, EXPORT, LOW, or 3DES/IDEA ciphers are offered |
| `hsts` | no HSTS header, or a max-age under 180 days (or 0) |
| `vuln` | any vulnerability check at MEDIUM or worse, RC4 included. BREACH is a `note`: testssl only sees that `/` is compressed |
| `grade` | below A (`full` only) |

CBC ciphers and RSA key exchange are `note`s.

## Exit codes

0 once every target has been tried, whatever it found; 2 for a bad line in `hosts` or nothing to
test; 3 when no target could be tested.
