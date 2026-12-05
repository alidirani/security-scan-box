#!/bin/sh
# zap-staging: see jobs/zap-staging/README.md. The engine is lib/zap/ (launch.sh starts the pinned ZAP container
# with run-inner.sh). launch.sh sits next to scope/ under /opt/security-scans, so a trial (run from
# /srv/security-scans with the same $SCOPE) finds it the same way.
set -eu
exec "$(dirname "$SCOPE")/lib/zap/launch.sh"
