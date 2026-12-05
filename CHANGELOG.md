# Changelog

## v0.1.0 — 2026-12-05

First release.

- `run-scan`: one scan at a time, egress check (own IP, no VPN), time limit and container cleanup,
  secret check with quarantine, publish, upload; `runs.log` states.
- `upload` and `upload.list`: only listed value-free summaries leave the box, with `meta.json` last,
  through a pinned, read-only AWS CLI container.
- `deploy`: merged `main` only, never backwards, never under a running scan, with a manifest the
  daily `selfcheck` compares against.
- Jobs: `attack-surface` (+ `attack-surface-nonprod`), `testssl`, `zap-prod` (passive),
  `zap-staging` (authenticated active), `selfcheck`.
- `lib/zap`: one ZAP engine with a host allow-list and deny-writes script inside ZAP, fail-closed
  post-scan gates, and value-free findings and diffs.
- `terraform/results-bucket`: bucket, KMS key, write-only box user, reader policy; 5 tests.
- 300 offline checks in ten suites; shellcheck, actionlint, TFLint and Trivy in CI.
