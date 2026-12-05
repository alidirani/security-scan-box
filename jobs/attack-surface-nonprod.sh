#!/bin/sh
# attack-surface-nonprod: the attack-surface job on non-prod targets only, run by hand (no cron
# line): the staging anchors and the staging names. Run it before the first prod run.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
JOB_DIR=$here/attack-surface exec "$here/attack-surface.sh"
