#!/bin/sh
# Checks the shared exclusion list is the single source:
#   1. scope/exclusions.txt exists, and no other tracked file is a copy of it.
#   2. No entry of the list appears verbatim in any job config file, so a job can't carry a
#      divergent copy (e.g. regexes typed into plan.yaml). Committed OpenAPI specs
#      (jobs/*/specs/) are skipped: they list every route by design.
# Jobs build their excludes from $SCOPE at runtime instead. CI runs it; by hand:
# sh tests/exclusions.sh
set -u

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)
list=$root/scope/exclusions.txt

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

check "scope/exclusions.txt exists" yes "$([ -f "$list" ] && echo yes || echo no)"
[ -f "$list" ] || { echo "exclusions: $pass passed, $fail failed"; exit 1; }

tmp=$(mktemp)
patterns=$(mktemp)
trap 'rm -f "$tmp" "$patterns"' EXIT

# 1. No other tracked file is a copy of the list (byte-identical, or named exclusions.txt).
copies=
find "$root" -type f -not -path '*/.git/*' > "$tmp"
while IFS= read -r f; do
    [ "$f" != "$list" ] || continue
    if [ "$(basename "$f")" = exclusions.txt ] || cmp -s "$f" "$list"; then
        copies="$copies ${f#"$root"/}"
    fi
done < "$tmp"
check "no second copy of the exclusion list exists" "" "$copies"

# 2. No entry of the list appears verbatim in a job config file (OpenAPI specs excluded).
grep -v -e '^#' -e '^[[:space:]]*$' "$list" > "$patterns"
dups=
if [ -d "$root/jobs" ]; then
    find "$root/jobs" -type f -not -path '*/specs/*' > "$tmp"
    while IFS= read -r f; do
        if grep -qFf "$patterns" "$f"; then
            dups="$dups ${f#"$root"/}"
        fi
    done < "$tmp"
fi
check "no job config carries an entry of the list (specs excluded)" "" "$dups"

echo "exclusions: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
