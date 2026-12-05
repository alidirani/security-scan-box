# attack-surface

Each week, `jobs/attack-surface.sh` lists the public names in your zones and the open TCP ports and
services on the addresses you own, then compares them with the last `ok` run. A new port, a new
name, a dangling CNAME or a load balancer that moved shows up as one line in `changes.txt` or
`unexpected.txt`.

## Scope

- **Names** come from subfinder (passive sources only), `declared.txt` (what your infrastructure
  code declares) and the last `ok` run's names. dnsx resolves all of them. That's DNS only: it never
  contacts your hosts.
- **HTTP:** httpx sends one `GET /` on ports 80 and 443 to each name with an address, at up to 5
  requests per second, with the User-Agent `security-scans (attack-surface)`.
  - It follows no redirect and requests no other path, so no excluded endpoint is ever requested
    (CONTRACT rule 6).
  - It skips names that match the shared exclusion list in `$SCOPE`.
- **Ports:** the port scan and version detection touch only the addresses in `owned.txt` (default
  deny):
  - addresses resolved at run time from a name anchor (a load balancer's or database's own DNS
    name);
  - fixed addresses whose pin passed (`tls:<name>`), or that your provider keeps for you
    (`retained-ip`).

  Never Cloudflare, vendors, NAT gateways, private ranges, the box itself, or an `exclude` anchor.
  - Before the first probe, `as_check_targets` refuses any target that isn't a resolving anchor's
    address. If it refuses, the run fails with nothing probed.
  - The scan is a TCP connect scan of `ports.txt` at no more than 50 connections per second.
  - Then `nmap --unprivileged -sT -sV`, on the open ports only, on one address per anchor: no
    scripts beyond the version-category ones `-sV` brings with it, no UDP and no OS detection.
- **Modes:** only the job named exactly `attack-surface` probes prod. `attack-surface-nonprod` (by
  hand only) and every trial probe the non-prod anchors and names, and nothing else.
- **No credentials:** the job has no env file. The containers run as nobody, with no capabilities
  and a read-only root.

## Files in a run folder

| File | What it holds |
|---|---|
| `run-info.txt` | Mode, the previous `ok` run compared with, counts and image digests. Read it first. |
| `changes.txt` | `+ <fact>` / `- <fact>` against the previous `ok` run's `summary.txt`. A baseline run starts with `# baseline: no previous ok run` and lists every fact with `+`. |
| `unexpected.txt` | The facts that need a person (below), whether they're new or not. |
| `summary.txt` | Every fact of this run, sorted. |
| `https-hosts.txt` | `host:port` for each name in your zones that completed TLS on an endpoint you own. `jobs/testssl.sh` reads it (CONTRACT rule 8), so change its format only with that job. |
| `anchors.txt`, `targets.txt` | Every anchor's state, and the exact addresses the port scan was given. |
| `subfinder.jsonl`, `dnsx.jsonl`, `httpx.jsonl`, `naabu.jsonl`, `nmap/` | The tools' raw output: evidence, and untrusted text (rule 7). They stay on the box. |
| `work/` | Intermediate files. |

`run-info.txt`, `changes.txt`, `unexpected.txt` and `summary.txt` also go to the results bucket
(`upload.list`).

**Facts** (`summary.txt`) are keyed by anchor, not by address, so a load balancer that changes
address isn't a change:
- `name <fqdn> <class>`, where the class is one of:
  - `proxied`: a Cloudflare-proxied record in your zone;
  - `owned:<anchor>`;
  - `vendor:<cname or address>`;
  - `excluded:<anchor>`;
  - `reserved:<address>`: a private, loopback, link-local or other reserved address, or the box's
    own. Never probed, so a DNS answer can't point the scanner at internal hosts or the metadata
    service;
  - `dangling:<cname>`: a CNAME to nothing, a possible subdomain takeover;
  - `nxdomain`, `no-address` or `dns-<status>`.
- `http <fqdn>:<port> <status> <certificate issuer>`
- `anchor <anchor> resolves|gone|mismatch|exclude|out-of-scope`
- `port <anchor> <port>/tcp`
- `service <anchor> <port>/tcp <service> <product version>`
- `ipv6 <anchor> <address>`: recorded, never probed.

**Unexpected** means any of these:
- a `port` fact that isn't in `accepted.txt`;
- an anchor that's `gone` or `mismatch`, or whose address left it while the scan ran
  (`moved-during-run`);
- a `dangling` or `reserved` name;
- a name in `declared.txt` that has lost its address;
- a name that's in neither `declared.txt` nor `accepted.txt`.

## Keeping the lists current

- **`declared.txt`** is your infrastructure code's DNS names. A DNS change in another repository
  can't touch this one, so the weekly run is the sync signal: an undeclared name, or a declared
  name that's gone, gets one ticket ("add it to the code, or accept it"), and whoever resolves the
  ticket updates `declared.txt` or `accepted.txt` in the same change.
- **`accepted.txt`** lists known exposures. Each line has a reason and a date, and the file changes
  only by PR.
- **`owned.txt`** lists your addresses. A new public resource is added by PR; a server that's being
  retired loses its line before it's deleted.
- **`ports.txt`** is nmap 7.97's top 1000 TCP ports by frequency, plus the database, queue and
  admin ports listed in its header.

## Cloud inventory check

The box has no cloud access on purpose. Before each weekly run, someone with read-only access (a
person, or an ops agent) compares the cloud with `owned.txt`. On AWS it needs
`ec2:DescribeRegions`, `ec2:DescribeNetworkInterfaces`, `ec2:DescribeAddresses` and
`ec2:DescribeSecurityGroups`:

```sh
for r in $(aws ec2 describe-regions --query 'Regions[].RegionName' --output text); do
    echo "== $r"
    aws ec2 describe-network-interfaces --region "$r" --filters 'Name=association.public-ip,Values=*' \
        --query 'NetworkInterfaces[].[Association.PublicIp,InterfaceType,Description,join(`,`,Groups[].GroupName)]' --output text
    aws ec2 describe-network-interfaces --region "$r" \
        --query 'NetworkInterfaces[?length(Ipv6Addresses) > `0`].[NetworkInterfaceId,Description]' --output text
    aws ec2 describe-addresses --region "$r" \
        --query 'Addresses[].[PublicIp,NetworkInterfaceId,(Tags[?Key==`Name`]|[0].Value)]' --output text
    aws ec2 describe-security-groups --region "$r" --query 'SecurityGroups[].[GroupName,
        join(`,`, IpPermissions[?length(IpRanges[?CidrIp==`0.0.0.0/0`]) > `0` || length(Ipv6Ranges[?CidrIpv6==`::/0`]) > `0`]
        .join(`/`, [IpProtocol, to_string(FromPort), to_string(ToPort)]))]' --output text
done
```

Report:
- a public interface or elastic IP that's neither an `owned.txt` anchor nor a NAT gateway;
- an anchor that's no longer in the account;
- an internet-open security group rule on a public interface's group that has no `port` line in
  `accepted.txt`. That covers `exclude` anchors too: they're never probed, but a new rule on them
  is reported.
