#!/bin/sh
# lib/zap/launch.sh — host side, shared by every jobs/zap-*.sh.
#
# run-scan has already done the egress check and exported JOB, OUT, JOB_DIR, ENV_FILE, SCOPE and
# SCAN_UA (CONTRACT.md, "Adding a scan"). This launches the pinned ZAP container with the shared
# engine (run-inner.sh), the job's inputs and the shared exclusion list — and nothing else. No
# --privileged, no Docker socket, no extra capabilities (CONTRACT rule 2).
set -eu

# ZAP 2.17.0, pinned by digest (multi-arch index; comment names the tag/version/date — rule 1).
image="ghcr.io/zaproxy/zaproxy@sha256:030d3df57735dacbb83464854758e674dd9ad01d79d12a129a8e58b1fd384238" # stable 2.17.0 20261026

# lib/zap sits next to scope/ under /opt/security-scans; resolve it via $SCOPE so a trial (run
# from /srv/security-scans with the same $SCOPE) finds it too. Mounted read-only at /common.
common=$(dirname "$SCOPE")/lib/zap

# Mounts: /out is writable (run-scan made it 0777 so any container uid can write); the rest are
# read-only. The image has no entrypoint and runs as the non-root 'zap' user.
set -- --rm --label "security-scans.job=$JOB" \
    --cap-drop ALL --security-opt no-new-privileges \
    -v "$OUT:/out" \
    -v "$JOB_DIR:/job:ro" \
    -v "$SCOPE:/scope:ro" \
    -v "$common:/common:ro" \
    -e "SCAN_UA=$SCAN_UA"

# Credentials only when an admin created the job's env file (authenticated jobs); passive jobs get none.
# The engine fails closed if an active job finds no credentials.
if [ -s "$ENV_FILE" ]; then
    set -- "$@" --env-file "$ENV_FILE"
fi

# Previous run's findings.txt, for the engine's changes.txt (mounted read-only at /prev-findings.txt).
# Only the latest `ok` run of THIS job, at a published path of the form reports/<job>/<YYYY-MM-DD>[.n]
# (CONTRACT rule 8): a job runs as root, so this path+state check — not file modes — is what keeps a
# quarantined or look-alike folder out. A trial or a first run has none, so the engine writes a
# baseline. The engine reads the file as untrusted text (rule 7).
reports=/srv/security-scans/reports
pf=$(awk -v j="$JOB" '$2 == j && $3 == "ok" { f = $NF } END { print f }' "$reports/runs.log" 2> /dev/null) || pf=''
if printf '%s\n' "$pf" | grep -Eqx "$reports/$JOB/[0-9]{4}-[0-9]{2}-[0-9]{2}(\.[0-9]+)?" &&
    [ -d "$pf" ] && [ ! -L "$pf" ] && [ -f "$pf/findings.txt" ] && [ ! -L "$pf/findings.txt" ]; then
    set -- "$@" -v "$pf/findings.txt:/prev-findings.txt:ro"
fi

# No -t (sig-proxy forwards signals without a TTY). --entrypoint /bin/sh makes run-inner.sh PID 1,
# so run-scan's `timeout` SIGTERM reaches its trap (which greps $OUT before the KILL).
exec docker run "$@" --entrypoint /bin/sh "$image" /common/run-inner.sh
