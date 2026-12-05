#!/bin/sh
# Daily check: Docker runs a container, the deployed files still match what ./deploy wrote, and
# nothing is scheduled outside the cron file.
set -eu

# busybox 1.37
docker run --rm --label "security-scans.job=$JOB" --network none -v "$OUT:/out" \
    busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec \
    sh -c 'date -u > /out/docker-ok.txt'
echo "docker ok"

cd /opt/security-scans
echo "deployed: $(cat DEPLOYED)"
find . -type f ! -name .manifest -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > "$OUT/manifest-now.txt"
if ! cmp -s .manifest "$OUT/manifest-now.txt"; then
    echo "drift: files differ from what was deployed:"
    diff .manifest "$OUT/manifest-now.txt" || true
    exit 1
fi
if ! cmp -s cron /etc/cron.d/security-scans; then
    echo "drift: /etc/cron.d/security-scans differs from cron"
    exit 1
fi
echo "no drift"

# Schedules: only the deployed cron file, unchanged cron files that packages own, and no personal
# crontabs.
bad=
for f in /etc/crontab /etc/anacrontab /etc/cron.d/* /etc/cron.hourly/* /etc/cron.daily/* \
    /etc/cron.weekly/* /etc/cron.monthly/*; do
    [ -e "$f" ] || continue # an empty folder leaves its pattern as is
    [ "$f" = /etc/cron.d/security-scans ] && continue
    pkg=$(dpkg -S "$f" 2> /dev/null | cut -d: -f1)
    if [ -z "$pkg" ]; then
        echo "unexpected schedule: $f"
        bad=1
    elif dpkg --verify "$pkg" 2> /dev/null | grep -q " $f\$"; then
        echo "changed schedule: $f"
        bad=1
    fi
done
for u in root agent; do
    if crontab -l -u "$u" > /dev/null 2>&1; then
        echo "unexpected crontab: $u"
        bad=1
    fi
done
[ -z "$bad" ] || exit 1
echo "no other schedules"
