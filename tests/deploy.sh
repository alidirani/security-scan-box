#!/bin/sh
# Regression tests for deploy. They run on Linux as any user, without the box: a throwaway git
# origin and clone, a copy of deploy whose box paths point into a temporary folder, and mocks for
# ssh (runs the command here), sudo, rsync (drops the host) and chown. Run: sh tests/deploy.sh
set -u

here=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
# The throwaway repos get no user or system git config (so no signing) and a fixed identity.
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.invalid
export GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.invalid
real_rsync=$(command -v rsync)
mkdir -p "$T/bin" "$T/box/cron.d"

# Mocks for the box's boundaries. The host is "fakebox", and its files live in $T/box.
cat > "$T/bin/ssh" << EOF
#!/bin/sh
# Mock: "ssh fakebox <command>" runs the command here. MOCK_SSH=read-fails fails the DEPLOYED read.
# MOCK_RACE=<commit> writes that commit to DEPLOYED just before the locked step, as a deploy from
# elsewhere would.
shift
case "\$*" in
*'if [ -e'*) [ "\${MOCK_SSH:-}" != read-fails ] || exit 255 ;;
*flock*) [ -z "\${MOCK_RACE:-}" ] || echo "\$MOCK_RACE 2026-01-01T00:00:00Z" > "$T/box/opt/DEPLOYED" ;;
esac
exec sh -c "\$*"
EOF
printf '#!/bin/sh\nexec "$@"\n' > "$T/bin/sudo"
printf '#!/bin/sh\n# Mock: everything is root-owned already.\n' > "$T/bin/chown"
cat > "$T/bin/rsync" << EOF
#!/bin/sh
# Mock: drops --rsync-path and the "fakebox:" prefix, then runs the real rsync here.
for a do
    shift
    case \$a in --rsync-path=*) continue ;; fakebox:*) a=\${a#fakebox:} ;; esac
    set -- "\$@" "\$a"
done
exec $real_rsync "\$@"
EOF
chmod 755 "$T"/bin/*
PATH=$T/bin:$PATH
export PATH

# The repo: c1, then c2 on main. c3 is newer than c2, and this clone hasn't merged it.
git init -q --bare -b main "$T/origin.git"
git clone -q "$T/origin.git" "$T/clone" 2> /dev/null
cd "$T/clone" || exit 1
printf '# cron\n' > cron
mkdir jobs
printf '#!/bin/sh\n' > jobs/x.sh
chmod 755 jobs/x.sh
git add cron jobs/x.sh
git commit -qm one
git push -q origin HEAD:main 2> /dev/null
c1=$(git rev-parse HEAD)
echo '# two' >> cron
git commit -qam two
git push -q origin HEAD:main 2> /dev/null
git fetch -q origin
c2=$(git rev-parse HEAD)
c3=$(git commit-tree "HEAD^{tree}" -p HEAD -m three)
sed -e "s#/opt/security-scans#$T/box/opt#g" -e "s#/run/lock/security-scans.lock#$T/box/lock#" \
    -e "s#/etc/cron.d/security-scans#$T/box/cron.d/security-scans#" "$here/../deploy" > deploy-test
chmod 755 deploy-test

pass=0
fail=0
check() { # check <what> <expected> <got>
    if [ "$2" = "$3" ]; then
        pass=$((pass + 1))
        echo "ok    $1"
    else
        fail=$((fail + 1))
        echo "FAIL  $1: expected [$2], got [$3]"
    fi
}
dep() { # dep [VAR=value ...]: one deploy to fakebox, with these mock settings; prints its last line
    env "$@" ./deploy-test fakebox 2>&1 | tail -n 1
}
mode() { stat -c %a "$1" 2> /dev/null || echo none; }
marker() { cut -d' ' -f1 "$T/box/opt/DEPLOYED"; }

check "a new box gets the commit" "deployed $c2" "$(dep)"
check "DEPLOYED names it" "$c2" "$(marker)"
check "the files are readable by every login" "755 644 755" \
    "$(mode "$T/box/opt") $(mode "$T/box/opt/cron") $(mode "$T/box/opt/jobs/x.sh")"
check "the cron file is installed" "$(cat cron)" "$(cat "$T/box/cron.d/security-scans")"
check "the staging folder is gone" 0 "$(ls -d "$T"/box/opt.* 2> /dev/null | wc -l)"
check "the same commit deploys again" "deployed $c2" "$(dep)"

check "a failed DEPLOYED read stops it" "can't read DEPLOYED on the box: deploy again once it's reachable" \
    "$(dep MOCK_SSH=read-fails)"
echo "$c3 2026-01-01T00:00:00Z" > "$T/box/opt/DEPLOYED"
check "a clone older than the box stops it" "HEAD is older than the deployed $c3: fetch first" "$(dep)"
echo "$c1 2026-01-01T00:00:00Z" > "$T/box/opt/DEPLOYED"
check "a deploy that lands in between stops it" "another deploy landed while this one ran: deploy again" \
    "$(dep MOCK_RACE="$c3")"
check "...and leaves the newer commit in place" "$c3" "$(marker)"
printf -- '--output=/tmp/x 2026-01-01T00:00:00Z\n' > "$T/box/opt/DEPLOYED"
check "a DEPLOYED that isn't a commit stops it" "DEPLOYED on the box doesn't name a commit: check the box" "$(dep)"
printf '%s a\n%s b\n' "$c1" "$c1" > "$T/box/opt/DEPLOYED"
check "a DEPLOYED with two lines stops it" "DEPLOYED on the box doesn't name a commit: check the box" "$(dep)"
: > "$T/box/opt/DEPLOYED"
check "an empty DEPLOYED stops it" "DEPLOYED on the box doesn't name a commit: check the box" "$(dep)"
echo "$c1 2026-01-01T00:00:00Z" > "$T/box/opt/DEPLOYED"
check "a running scan stops it" "can't deploy now: a scan is running; deploy again when it's done" \
    "$(flock "$T/box/lock" ./deploy-test fakebox 2>&1 | tail -n 1)"
check "...and DEPLOYED is unchanged" "$c1" "$(marker)"
git commit -q --allow-empty -m local
check "unmerged work stops it" "HEAD isn't origin/main: deploy only what's merged" "$(dep)"

echo "deploy: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
